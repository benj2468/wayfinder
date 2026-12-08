//! The shared radio world: free-space path loss, airtime, collisions with
//! capture, half-duplex and jammers.
//!
//! Router-free on purpose. [`Medium`] knows positions, who is on the air and
//! what each receiver is hearing; it never sees a `Driver`. That keeps the
//! physics testable on hand-placed frames, which is the only way to put two
//! frames on the air at exactly the same instant.

use std::rc::Rc;

use interfaces::link::LinkMetrics;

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

/// Free-space path loss in dB over `distance_m` at `freq_hz`.
///
/// Port of `FreeSpacePathLoss.path_loss_db` (`sim/src/wayfinder_sim/channel.py`):
/// distances under a metre count as one, so a jammer on top of a node is a
/// strong signal rather than a `log(0)`.
pub(crate) fn path_loss_db(distance_m: f64, freq_hz: f64) -> f64 {
    let _ = (distance_m, freq_hz, SPEED_OF_LIGHT_M_S);
    todo!()
}

/// What became of one reception when its frame ended.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Outcome {
    /// It arrived intact: hand `frame` to the router with `metrics`.
    Delivered {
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

/// The shared channel every node is on. See the module docs.
pub(crate) struct Medium {}

impl Medium {
    /// A medium for these nodes (indexed as in `nodes`) and jammers.
    pub(crate) fn new(radio: &Radio, nodes: &[NodeSpec], jammers: &[JammerSpec]) -> Self {
        let _ = (radio, nodes, jammers);
        todo!()
    }

    /// How long a frame of `len` bytes is on the air, in microseconds
    /// (`FixedRate.airtime_s` with no overhead bytes). Never zero.
    pub(crate) fn airtime_us(&self, len: usize) -> u64 {
        let _ = len;
        todo!()
    }

    /// Put `frame` on the air from `src` over `[now_us, now_us + airtime_us)`.
    ///
    /// Opens a reception at every powered-on node within range, drawing each
    /// one's faded RSSI from `rng`, and returns `(receiver, reception id)` for
    /// the caller to [`settle`](Self::settle) when the frame ends. `epochs`
    /// and `up` are every node's current boot epoch and power state.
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
        let _ = (src, now_us, airtime_us, frame, epochs, up, rng);
        todo!()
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
        let _ = (dst, id, epochs, up, rng);
        todo!()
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
            Outcome::Delivered { frame: f, metrics } => {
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
