//! The shared radio world: free-space path loss, airtime, collisions with
//! capture, half-duplex and jammers.
//!
//! Router-free on purpose. [`Medium`] knows positions, who is on the air and
//! what each receiver is hearing; it never sees a `Driver`. That keeps the
//! physics testable on hand-placed frames, which is the only way to put two
//! frames on the air at exactly the same instant.

use std::rc::Rc;

use interfaces::link::LinkMetrics;
use wayfinder::link::LinkSpeed;

use crate::csma::Countdown;
use crate::csma::Csma;
use crate::csma::Verdict;
use crate::rng::Rng;
use crate::scenario::JammerSpec;
use crate::scenario::NodeSpec;
use crate::scenario::Radio;

/// `FreeSpacePathLoss.rssi_floor_dbm`: at or below it, quality is 0.
const RSSI_FLOOR_DBM: f64 = -100.0;
/// `FreeSpacePathLoss.rssi_ceiling_dbm`: at or above it, quality is 255.
const RSSI_CEILING_DBM: f64 = -60.0;
/// Speed of light, for free-space path loss.
const SPEED_OF_LIGHT_M_S: f64 = 299_792_458.0;
/// How often a radio held silent by a jammer listens again
/// (`scenario.py`'s `_NOISE_POLL_MS`).
const NOISE_POLL_US: u64 = 1000;

/// Free-space path loss in dB over `distance_m` at `freq_hz`.
///
/// Port of `FreeSpacePathLoss.path_loss_db` (`sim/src/wayfinder_sim/channel.py`):
/// distances under a metre count as one, so a jammer on top of a node is a
/// strong signal rather than a `log(0)`.
pub(crate) fn path_loss_db(distance_m: f64, freq_hz: f64) -> f64 {
    let d = distance_m.max(1.0);
    20.0 * libm::log10(d)
        + 20.0 * libm::log10(freq_hz)
        + 20.0 * libm::log10(4.0 * core::f64::consts::PI / SPEED_OF_LIGHT_M_S)
}

/// dBm to milliwatts.
fn mw(dbm: f64) -> f64 {
    libm::pow(10.0, dbm / 10.0)
}

/// What became of one reception when its frame ended.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Outcome {
    /// It arrived intact: hand `frame` to the router with `metrics`.
    Delivered {
        /// The node that sent it.
        src: usize,
        /// The link frame's wire bytes.
        frame: Rc<[u8]>,
        /// What the receiving radio measured.
        metrics: LinkMetrics,
    },
    /// It was lost, and why.
    Lost(Loss),
}

/// Why a reception was lost, for the per-node counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Loss {
    /// The transmitter or receiver powered off (or rebooted) during it.
    Outage,
    /// The receiver was transmitting during part of it.
    HalfDuplex,
    /// Overlapping frames out-powered it by less than the capture margin.
    Collision,
    /// A jammer out-powered it by less than the capture margin.
    Jammed,
    /// It was alone on the air and the channel lost it anyway.
    Noise,
}

/// One frame arriving at one receiver.
struct Reception {
    id: u64,
    src: usize,
    start_us: u64,
    end_us: u64,
    rssi_dbm: f64,
    /// `FreeSpacePathLoss.delivery_probability` at `rssi_dbm`.
    delivery_probability: f64,
    /// The sender's and receiver's boot epochs when it started: a change in
    /// either by the end means that end powered off during it.
    src_epoch: u32,
    dst_epoch: u32,
    frame: Rc<[u8]>,
    /// Already settled; kept only while it can still overlap one that is not.
    settled: bool,
}

/// One node's radio: what it sent and what it is hearing.
#[derive(Default)]
struct RadioState {
    /// `[start, end)` of its own transmissions, for half-duplex.
    tx: Vec<(u64, u64)>,
    rx: Vec<Reception>,
    /// `[start, end)` of what it sensed on the channel, and of the time frames
    /// reserved for their ACKs (`_Radio.busy`). Kept only with `csma`, and only
    /// as far back as its countdown looks.
    busy: Vec<(u64, u64)>,
    /// Its wait for the channel, if it is waiting.
    countdown: Option<Countdown>,
}

impl RadioState {
    /// The channel is busy over the window, as far as this radio knows.
    fn sensed(&mut self, start_us: u64, end_us: u64) {
        let from_us = self
            .countdown
            .map_or(start_us, |c| c.quiet_us.min(start_us));
        self.busy.retain(|&(_, end)| end > from_us);
        self.busy.push((start_us, end_us));
    }

    /// Forget what can no longer overlap anything unsettled: a settled
    /// reception or a transmission that ended before every pending reception
    /// started (and before `now_us`, since any new one starts at or after it).
    fn prune(&mut self, now_us: u64) {
        let horizon = self
            .rx
            .iter()
            .filter(|r| !r.settled)
            .map(|r| r.start_us)
            .min()
            .map_or(now_us, |s| s.min(now_us));
        self.rx.retain(|r| !r.settled || r.end_us > horizon);
        self.tx.retain(|&(_, end)| end > horizon);
    }
}

/// A jammer, with its received power at each node precomputed.
struct Jam {
    on_us: u64,
    off_us: Option<u64>,
    /// Its power at node `i`, in milliwatts.
    at_node_mw: Vec<f64>,
}

impl Jam {
    /// `Jammer.overlaps` for a continuous jammer: on at any point in
    /// `[start, end]`.
    fn overlaps(&self, start_us: u64, end_us: u64) -> bool {
        self.on_us <= end_us && self.off_us.is_none_or(|off| off > start_us)
    }

    /// `Jammer.on_time_s`: how long it transmits within `[start, end)`.
    fn on_time_us(&self, start_us: u64, end_us: u64) -> u64 {
        let end_us = self.off_us.map_or(end_us, |off| off.min(end_us));
        end_us.saturating_sub(self.on_us.max(start_us))
    }
}

/// The shared channel every node is on. See the module docs.
pub(crate) struct Medium {
    tx_power_dbm: f64,
    bitrate_bps: f64,
    capture_db: f64,
    noise_sigma_db: f64,
    delivery_steepness: f64,
    csma: Option<Csma>,
    /// `path_loss[src][dst]`, or `None` beyond `max_range_m`. Nodes never
    /// move, so this is fixed at construction.
    path_loss: Vec<Vec<Option<f64>>>,
    jammers: Vec<Jam>,
    radios: Vec<RadioState>,
    next_id: u64,
}

/// Seconds to whole microseconds, saturating (validation bounds every input).
fn us(seconds: f64) -> u64 {
    libm::round(seconds * 1e6) as u64
}

impl Medium {
    /// A medium for these nodes (indexed as in `nodes`) and jammers.
    pub(crate) fn new(radio: &Radio, nodes: &[NodeSpec], jammers: &[JammerSpec]) -> Self {
        let distance = |ax: f64, ay: f64, bx: f64, by: f64| libm::hypot(ax - bx, ay - by);
        let path_loss = nodes
            .iter()
            .map(|a| {
                nodes
                    .iter()
                    .map(|b| {
                        let d = distance(a.x, a.y, b.x, b.y);
                        (d <= radio.max_range_m).then(|| path_loss_db(d, radio.freq_hz))
                    })
                    .collect()
            })
            .collect();
        let jammers = jammers
            .iter()
            .map(|j| Jam {
                on_us: us(j.on_s),
                off_us: j.off_s.map(us),
                // A jammer is heard at any distance, as `Jammer.received_dbm`
                // is: the cut-off is the node radios' link budget, not physics.
                at_node_mw: nodes
                    .iter()
                    .map(|n| {
                        mw(j.power_dbm - path_loss_db(distance(j.x, j.y, n.x, n.y), radio.freq_hz))
                    })
                    .collect(),
            })
            .collect();
        Self {
            tx_power_dbm: radio.tx_power_dbm,
            bitrate_bps: radio.bitrate_bps,
            capture_db: radio.capture_db,
            noise_sigma_db: radio.noise_sigma_db,
            delivery_steepness: radio.delivery_steepness,
            csma: radio.csma.map(|preset| preset.rules()),
            path_loss,
            jammers,
            radios: nodes.iter().map(|_| RadioState::default()).collect(),
            next_id: 0,
        }
    }

    /// How fast its routers are told it is (`Link.speed` in Python).
    pub(crate) fn speed(&self) -> LinkSpeed {
        if self.bitrate_bps < 100e3 {
            LinkSpeed::Slow
        } else if self.bitrate_bps > 2e6 {
            LinkSpeed::Fast
        } else {
            LinkSpeed::Medium
        }
    }

    /// How long a frame of `len` bytes is on the air, in microseconds
    /// (`FixedRate.airtime_s` with no overhead bytes). Never zero.
    pub(crate) fn airtime_us(&self, len: usize) -> u64 {
        us(len as f64 * 8.0 / self.bitrate_bps).max(1)
    }

    /// `FreeSpacePathLoss.quality`: RSSI mapped linearly onto `0..=255`
    /// between the floor and the ceiling.
    fn quality(rssi_dbm: f64) -> u8 {
        let frac = (rssi_dbm - RSSI_FLOOR_DBM) / (RSSI_CEILING_DBM - RSSI_FLOOR_DBM);
        libm::round(frac.clamp(0.0, 1.0) * 255.0) as u8
    }

    /// `FreeSpacePathLoss.delivery_probability`: a logistic waterfall centred
    /// between the floor and the ceiling.
    fn delivery_probability(&self, rssi_dbm: f64) -> f64 {
        let midpoint = (RSSI_FLOOR_DBM + RSSI_CEILING_DBM) / 2.0;
        1.0 / (1.0 + libm::exp(-self.delivery_steepness * (rssi_dbm - midpoint)))
    }

    /// Put `frame` on the air from `src` over `[now_us, now_us + airtime_us)`.
    ///
    /// Opens a reception at every powered-on node within range, drawing each
    /// one's faded RSSI from `rng`, and returns `(receiver, reception id)` for
    /// the caller to [`settle`](Self::settle) when the frame ends. `epochs`
    /// and `up` are every node's current boot epoch and power state.
    ///
    /// Port of `Simulation._transmit`/`_air_contended` (`scenario.py`), with
    /// `FreeSpacePathLoss.evaluate` (`channel.py`) for each receiver.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn transmit(
        &mut self,
        src: usize,
        now_us: u64,
        airtime_us: u64,
        frame: Rc<[u8]>,
        epochs: &[u32],
        up: &[bool],
        rng: &mut Rng,
    ) -> Vec<(usize, u64)> {
        let end_us = now_us.saturating_add(airtime_us);
        if let Some(radio) = self.radios.get_mut(src) {
            radio.prune(now_us);
            radio.tx.push((now_us, end_us));
        }
        let Some(losses) = self.path_loss.get(src) else {
            return Vec::new();
        };
        let src_epoch = epochs.get(src).copied().unwrap_or_default();
        let mut opened = Vec::new();
        for (dst, loss) in losses.iter().enumerate() {
            let Some(loss) = *loss else { continue };
            if dst == src || !up.get(dst).copied().unwrap_or(false) {
                continue;
            }
            let rssi_dbm = self.tx_power_dbm - loss + rng.gauss() * self.noise_sigma_db;
            let id = self.next_id;
            self.next_id += 1;
            let reception = Reception {
                id,
                src,
                start_us: now_us,
                end_us,
                rssi_dbm,
                delivery_probability: self.delivery_probability(rssi_dbm),
                src_epoch,
                dst_epoch: epochs.get(dst).copied().unwrap_or_default(),
                frame: Rc::clone(&frame),
                settled: false,
            };
            if let Some(radio) = self.radios.get_mut(dst) {
                radio.prune(now_us);
                radio.rx.push(reception);
                if self.csma.is_some_and(|c| rssi_dbm >= c.sense_dbm) {
                    radio.sensed(now_us, end_us);
                }
                opened.push((dst, id));
            }
        }
        opened
    }

    /// The listen-before-talk rules every radio here follows, if any.
    pub(crate) fn csma(&self) -> Option<Csma> {
        self.csma
    }

    /// Whether reception `id` at `dst` was strong enough to sense.
    pub(crate) fn sensed_reception(&self, dst: usize, id: u64) -> bool {
        self.csma.is_some_and(|c| {
            self.radios
                .get(dst)
                .and_then(|radio| radio.rx.iter().find(|r| r.id == id))
                .is_some_and(|r| r.rssi_dbm >= c.sense_dbm)
        })
    }

    /// Node `n` leaves room for the ACK of a frame that has just ended,
    /// whether it is owed to somebody else or its own to send.
    pub(crate) fn reserve_ack(&mut self, n: usize, now_us: u64) {
        if let Some(csma) = self.csma
            && let Some(radio) = self.radios.get_mut(n)
        {
            radio.sensed(now_us, now_us + csma.ack_room_us());
        }
    }

    /// Node `n` starts waiting for the channel, `slots` of backoff to count.
    /// Returns when to [`judge`](Self::judge) it, or `None` without `csma`.
    pub(crate) fn listen(&mut self, n: usize, now_us: u64, slots: u32) -> Option<u64> {
        let csma = self.csma?;
        let radio = self.radios.get_mut(n)?;
        let (countdown, end_us) = Countdown::start(&csma, now_us, slots, &radio.busy);
        radio.countdown = Some(countdown);
        Some(end_us)
    }

    /// Whether node `n`, whose countdown was to end at `now_us`, may send.
    /// `None` if it is not waiting.
    pub(crate) fn judge(&mut self, n: usize, now_us: u64) -> Option<Verdict> {
        let csma = self.csma?;
        let jammers = &self.jammers;
        // `Simulation._noisy_ms`.
        let noisy_us = |start_us: u64, end_us: u64| {
            let on = || jammers.iter().filter(|j| j.overlaps(start_us, end_us));
            let noise_mw: f64 = on().filter_map(|j| j.at_node_mw.get(n)).sum();
            if noise_mw < mw(csma.energy_dbm) {
                return 0;
            }
            on().map(|j| j.on_time_us(start_us, end_us))
                .max()
                .unwrap_or(0)
        };
        let radio = self.radios.get_mut(n)?;
        let countdown = radio.countdown.as_mut()?;
        let verdict = countdown.judge(&csma, now_us, NOISE_POLL_US, &radio.busy, noisy_us);
        if verdict == Verdict::Send {
            radio.countdown = None;
        }
        Some(verdict)
    }

    /// Node `n` stops waiting for the channel: it powered off.
    pub(crate) fn stop_listening(&mut self, n: usize) {
        if let Some(radio) = self.radios.get_mut(n) {
            radio.countdown = None;
        }
    }

    /// Decide reception `id` at `dst`, now that its frame has ended.
    ///
    /// Port of `Simulation._reception_proc` (`scenario.py`): an outage first,
    /// then half-duplex, then the capture test against overlapping frames
    /// plus jammers, then the channel's own delivery draw from `rng`.
    pub(crate) fn settle(
        &mut self,
        dst: usize,
        id: u64,
        epochs: &[u32],
        up: &[bool],
        rng: &mut Rng,
    ) -> Outcome {
        let outcome = self.decide(dst, id, epochs, up, rng);
        if let Some(radio) = self.radios.get_mut(dst) {
            if let Some(rec) = radio.rx.iter_mut().find(|r| r.id == id) {
                rec.settled = true;
            }
            let now_us = radio.rx.iter().find(|r| r.id == id).map(|r| r.end_us);
            if let Some(now_us) = now_us {
                radio.prune(now_us);
            }
        }
        outcome
    }

    fn decide(&self, dst: usize, id: u64, epochs: &[u32], up: &[bool], rng: &mut Rng) -> Outcome {
        let Some(radio) = self.radios.get(dst) else {
            return Outcome::Lost(Loss::Outage);
        };
        let Some(rec) = radio.rx.iter().find(|r| r.id == id) else {
            return Outcome::Lost(Loss::Outage);
        };
        let epoch = |n: usize| epochs.get(n).copied().unwrap_or_default();
        if !up.get(dst).copied().unwrap_or(false) || epoch(dst) != rec.dst_epoch {
            return Outcome::Lost(Loss::Outage); // the receiver powered off mid-frame
        }
        if epoch(rec.src) != rec.src_epoch {
            return Outcome::Lost(Loss::Outage); // the transmitter powered off mid-frame
        }
        // `_Radio.transmitted_during`: any own transmission overlapping it.
        if radio
            .tx
            .iter()
            .any(|&(s, e)| s < rec.end_us && e > rec.start_us)
        {
            return Outcome::Lost(Loss::HalfDuplex);
        }
        let overlap_mw: f64 = radio
            .rx
            .iter()
            .filter(|o| o.id != id && o.start_us < rec.end_us && o.end_us > rec.start_us)
            .map(|o| mw(o.rssi_dbm))
            .sum();
        let jam_mw: f64 = self
            .jammers
            .iter()
            .filter(|j| j.overlaps(rec.start_us, rec.end_us))
            .filter_map(|j| j.at_node_mw.get(dst))
            .sum();
        let interference_mw = overlap_mw + jam_mw;
        if interference_mw > 0.0
            && rec.rssi_dbm - 10.0 * libm::log10(interference_mw) < self.capture_db
        {
            // Blame whichever contributed more, as `_reception_proc` does.
            return Outcome::Lost(if jam_mw >= overlap_mw {
                Loss::Jammed
            } else {
                Loss::Collision
            });
        }
        if rng.uniform() >= rec.delivery_probability {
            return Outcome::Lost(Loss::Noise);
        }
        Outcome::Delivered {
            src: rec.src,
            frame: Rc::clone(&rec.frame),
            metrics: LinkMetrics {
                rssi_dbm: Some(libm::round(rec.rssi_dbm) as i16),
                snr_db: None,
                quality: Some(Self::quality(rec.rssi_dbm)),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A radio with no fading, so every RSSI is the free-space figure.
    fn radio() -> Radio {
        Radio {
            tx_power_dbm: 20.0,
            max_range_m: 400.0,
            freq_hz: 2.4e9,
            bitrate_bps: 250_000.0,
            capture_db: 6.0,
            noise_sigma_db: 0.0,
            delivery_steepness: 0.3,
            tx_delay_ms: 10.0,
            csma: None,
        }
    }

    fn node(name: &str, x: f64) -> NodeSpec {
        NodeSpec {
            name: name.into(),
            x,
            y: 0.0,
        }
    }

    fn frame(tag: u8) -> Rc<[u8]> {
        Rc::from(vec![tag; 32])
    }

    /// Settle the reception `src`'s transmission opened at `dst`.
    fn settle_from(
        medium: &mut Medium,
        opened: &[(usize, u64)],
        dst: usize,
        epochs: &[u32],
        up: &[bool],
        rng: &mut Rng,
    ) -> Outcome {
        let (_, id) = opened
            .iter()
            .copied()
            .find(|(rx, _)| *rx == dst)
            .expect("no reception opened at dst");
        medium.settle(dst, id, epochs, up, rng)
    }

    fn lost(outcome: &Outcome) -> Option<Loss> {
        match outcome {
            Outcome::Lost(loss) => Some(*loss),
            Outcome::Delivered { .. } => None,
        }
    }

    #[test]
    fn path_loss_matches_the_python_model() {
        // 20 log10(d) + 20 log10(f) + 20 log10(4π/c), as channel.py computes.
        let expected = 20.0 * 100f64.log10()
            + 20.0 * 2.4e9f64.log10()
            + 20.0 * (4.0 * std::f64::consts::PI / SPEED_OF_LIGHT_M_S).log10();
        assert!((path_loss_db(100.0, 2.4e9) - expected).abs() < 1e-9);
        // Under a metre counts as one.
        assert_eq!(path_loss_db(0.0, 2.4e9), path_loss_db(1.0, 2.4e9));
    }

    #[test]
    fn airtime_is_bits_over_bitrate() {
        let m = Medium::new(&radio(), &[node("a", 0.0)], &[]);
        // 100 bytes at 250 kb/s is 3.2 ms.
        assert_eq!(m.airtime_us(100), 3_200);
        assert!(m.airtime_us(0) >= 1);
    }

    #[test]
    fn a_lone_strong_frame_arrives_with_its_metrics() {
        let nodes = [node("s", 0.0), node("r", 50.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let (epochs, up, mut rng) = ([0, 0], [true, true], Rng::new(1));
        let opened = m.transmit(0, 0, 1_000, frame(1), &epochs, &up, &mut rng);
        assert_eq!(opened.len(), 1, "only the receiver, never the sender");
        match settle_from(&mut m, &opened, 1, &epochs, &up, &mut rng) {
            Outcome::Delivered {
                frame: f, metrics, ..
            } => {
                assert_eq!(&*f, &*frame(1));
                // 20 dBm - FSPL(50 m) = -54 dBm: above the ceiling.
                assert_eq!(metrics.rssi_dbm, Some(-54));
                assert_eq!(metrics.quality, Some(255));
            }
            other => panic!("expected delivery, got {other:?}"),
        }
    }

    #[test]
    fn beyond_max_range_nothing_is_heard() {
        let nodes = [node("s", 0.0), node("far", 401.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let opened = m.transmit(
            0,
            0,
            1_000,
            frame(1),
            &[0, 0],
            &[true, true],
            &mut Rng::new(1),
        );
        assert!(opened.is_empty());
    }

    #[test]
    fn capture_lets_the_stronger_of_two_colliding_frames_through() {
        // r hears s from 20 m and w from 280 m: s out-powers w by ~23 dB.
        let nodes = [node("r", 0.0), node("s", 20.0), node("w", -280.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let (epochs, up, mut rng) = ([0; 3], [true; 3], Rng::new(1));
        let strong = m.transmit(1, 0, 1_000, frame(1), &epochs, &up, &mut rng);
        let weak = m.transmit(2, 500, 1_000, frame(2), &epochs, &up, &mut rng);
        let s = settle_from(&mut m, &strong, 0, &epochs, &up, &mut rng);
        let w = settle_from(&mut m, &weak, 0, &epochs, &up, &mut rng);
        assert_eq!(lost(&s), None, "the stronger frame is captured");
        assert_eq!(lost(&w), Some(Loss::Collision));
    }

    #[test]
    fn two_equal_colliding_frames_destroy_each_other() {
        let nodes = [node("r", 0.0), node("a", 100.0), node("b", -100.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let (epochs, up, mut rng) = ([0; 3], [true; 3], Rng::new(1));
        let a = m.transmit(1, 0, 1_000, frame(1), &epochs, &up, &mut rng);
        let b = m.transmit(2, 999, 1_000, frame(2), &epochs, &up, &mut rng);
        assert_eq!(
            lost(&settle_from(&mut m, &a, 0, &epochs, &up, &mut rng)),
            Some(Loss::Collision)
        );
        assert_eq!(
            lost(&settle_from(&mut m, &b, 0, &epochs, &up, &mut rng)),
            Some(Loss::Collision)
        );
    }

    #[test]
    fn frames_that_only_touch_do_not_collide() {
        let nodes = [node("r", 0.0), node("a", 100.0), node("b", -100.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let (epochs, up, mut rng) = ([0; 3], [true; 3], Rng::new(1));
        let a = m.transmit(1, 0, 1_000, frame(1), &epochs, &up, &mut rng);
        assert_eq!(
            lost(&settle_from(&mut m, &a, 0, &epochs, &up, &mut rng)),
            None
        );
        let b = m.transmit(2, 1_000, 1_000, frame(2), &epochs, &up, &mut rng);
        assert_eq!(
            lost(&settle_from(&mut m, &b, 0, &epochs, &up, &mut rng)),
            None
        );
    }

    #[test]
    fn a_radio_transmitting_misses_what_it_would_have_heard() {
        let nodes = [node("r", 0.0), node("s", 50.0), node("far", -350.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let (epochs, up, mut rng) = ([0; 3], [true; 3], Rng::new(1));
        let heard = m.transmit(1, 0, 1_000, frame(1), &epochs, &up, &mut rng);
        // r keys up mid-frame (towards a node s cannot reach at all).
        m.transmit(0, 400, 100, frame(2), &epochs, &up, &mut rng);
        assert_eq!(
            lost(&settle_from(&mut m, &heard, 0, &epochs, &up, &mut rng)),
            Some(Loss::HalfDuplex)
        );
    }

    #[test]
    fn a_jammer_silences_receivers_near_it_and_not_far_from_it() {
        // Two identical 100 m links, one beside the jammer, one 1 km away.
        let nodes = [
            node("near_rx", 10.0),
            node("near_tx", 110.0),
            node("far_rx", 1_000.0),
            node("far_tx", 1_100.0),
        ];
        let jammer = JammerSpec {
            x: 0.0,
            y: 0.0,
            power_dbm: 20.0,
            on_s: 0.0,
            off_s: None,
        };
        let mut m = Medium::new(&radio(), &nodes, &[jammer]);
        let (epochs, up, mut rng) = ([0; 4], [true; 4], Rng::new(1));
        let near = m.transmit(1, 0, 1_000, frame(1), &epochs, &up, &mut rng);
        let far = m.transmit(3, 0, 1_000, frame(2), &epochs, &up, &mut rng);
        assert_eq!(
            lost(&settle_from(&mut m, &near, 0, &epochs, &up, &mut rng)),
            Some(Loss::Jammed)
        );
        assert_eq!(
            lost(&settle_from(&mut m, &far, 2, &epochs, &up, &mut rng)),
            None
        );
    }

    #[test]
    fn a_jammer_only_counts_inside_its_window() {
        let nodes = [node("r", 10.0), node("s", 110.0)];
        let jammer = JammerSpec {
            x: 0.0,
            y: 0.0,
            power_dbm: 20.0,
            on_s: 1.0,
            off_s: Some(2.0),
        };
        let mut m = Medium::new(&radio(), &nodes, &[jammer]);
        let (epochs, up, mut rng) = ([0; 2], [true; 2], Rng::new(1));
        for (start_us, jammed) in [(0, false), (1_500_000, true), (2_000_000, false)] {
            let opened = m.transmit(1, start_us, 1_000, frame(1), &epochs, &up, &mut rng);
            let outcome = settle_from(&mut m, &opened, 0, &epochs, &up, &mut rng);
            assert_eq!(
                lost(&outcome) == Some(Loss::Jammed),
                jammed,
                "at {start_us} us"
            );
        }
    }

    #[test]
    fn a_frame_is_lost_if_either_end_reboots_during_it() {
        let nodes = [node("r", 0.0), node("s", 50.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let mut rng = Rng::new(1);
        let opened = m.transmit(1, 0, 1_000, frame(1), &[0, 0], &[true, true], &mut rng);
        // The sender rebooted mid-frame.
        let outcome = settle_from(&mut m, &opened, 0, &[0, 1], &[true, true], &mut rng);
        assert_eq!(lost(&outcome), Some(Loss::Outage));
        let opened = m.transmit(1, 2_000, 1_000, frame(1), &[0, 1], &[true, true], &mut rng);
        // The receiver powered off mid-frame.
        let outcome = settle_from(&mut m, &opened, 0, &[0, 1], &[false, true], &mut rng);
        assert_eq!(lost(&outcome), Some(Loss::Outage));
    }

    #[test]
    fn a_powered_off_node_opens_no_reception() {
        let nodes = [node("r", 0.0), node("s", 50.0)];
        let mut m = Medium::new(&radio(), &nodes, &[]);
        let opened = m.transmit(
            1,
            0,
            1_000,
            frame(1),
            &[0, 0],
            &[false, true],
            &mut Rng::new(1),
        );
        assert!(opened.is_empty());
    }
}
