//! The event loop: nodes, the shared medium, streams and events.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::BinaryHeap;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use wayfinder::config::TrickleConfig;
use wayfinder::features::KeepAliveConfig;
use wayfinder::features::LinkFeatures;
use wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN;
use wayfinder::interfaces::frame::Mac;
use wayfinder_alarm::SharedBoard;
use wayfinder_alarm::with_board;
use wayfinder_tick_driver::Driver;

use crate::credentials::Credentials;
use crate::csma::Csma;
use crate::csma::Verdict;
use crate::csma::wants_ack;
use crate::radio::Loss;
use crate::radio::Medium;
use crate::radio::Outcome;
use crate::rng::Rng;
use crate::scenario::POWER_DBM_RANGE;
use crate::scenario::Scenario;
use crate::scenario::ScenarioError;
use crate::scenario::position;
use crate::scenario::within;

/// Tick cadence: `i_min / 4`, clamped to `[10, 1000]` ms (`scenario.py`'s
/// `_TICK_INTERVAL_DIVISOR`, `_MIN_TICK_INTERVAL_MS`, `_MAX_TICK_INTERVAL_MS`).
const TICK_DIVISOR: u64 = 4;
const TICK_MS_RANGE: (u64, u64) = (10, 1000);
/// Frames a radio holds waiting for the air before it drops (`Medium.queue_limit`).
const QUEUE_LIMIT: usize = 32;
/// Most attacker radios one run may have.
const MAX_ATTACKERS: usize = 8;
/// The locally administered OUI auto-derived MACs use (`scenario.py`'s
/// `_AUTO_MAC_OUI`) in an unsigned run; the last byte is the node's place in
/// the file, counting from 1 as `Simulation` does. A signed run takes each MAC
/// from the node's certificate instead (`Credentials::mac`).
const AUTO_MAC_OUI: [u8; 5] = [0x02, 0, 0, 0, 0];
/// A stream packet's payload: this magic, then the flow id (u16) and sequence
/// number (u32), big-endian — `traffic.py`'s `encode_payload`.
const FLOW_MAGIC: &[u8; 6] = b"wfFLOW";
const FLOW_PAYLOAD_LEN: usize = 12;
/// Odd constant separating the per-node phase streams from the delivery stream.
const PHASE_STREAM: u64 = 0xa076_1d64_78bd_642f;
/// Separates the MAC-prefix draw from the run's other streams; must match
/// `scenario.py`'s `_MAC_STREAM`, so both engines draw the same prefix.
const MAC_STREAM: u64 = 0xe703_7ed1_a0b4_28db;

/// The first five bytes of every unsigned node's MAC: [`AUTO_MAC_OUI`], or,
/// with a `mac_seed`, `0x02` (locally administered, unicast) and four bytes
/// drawn from it (`scenario.py`'s `_auto_mac_prefix`). A router's Trickle
/// jitter reads bytes 2-5 of its MAC: the last three drawn bytes and the
/// node's number, so the first drawn byte is never read and a seed picks one
/// of 2^24 OGM schedules. The last byte stays the node's number, so the MACs
/// of one run stay distinct.
fn auto_mac_prefix(mac_seed: Option<u64>) -> [u8; 5] {
    match mac_seed {
        None => AUTO_MAC_OUI,
        Some(seed) => {
            let [b, c, d, e] = (Rng::new(seed ^ MAC_STREAM).next_u64() as u32).to_le_bytes();
            [0x02, b, c, d, e]
        }
    }
}

/// One scheduled happening. The derived order only breaks ties between events
/// at the same instant *and* insertion number, which never happens; it exists
/// so the heap can hold them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    /// Node `0` ticks its router. `true` keeps its tick chain going.
    Tick(usize, bool),
    /// Node `0`'s next waiting re-flood is due (design 61).
    Wake(usize),
    /// Node `0`'s transmit delay for its head-of-queue frame is over; it was
    /// in boot epoch `1`.
    TxStart(usize, u32),
    /// Node `0` finished sending a frame; it was in boot epoch `1`.
    TxDone(usize, u32),
    /// Reception `1` at node `0` ended.
    RxEnd(usize, u64),
    /// With `csma`, node `0`'s wait for the channel was to end now; it was in
    /// boot epoch `1`.
    Contend(usize, u32),
    /// Node `0`, in boot epoch `1`, answers exchange `2` with an ACK.
    AckStart(usize, u32, u64),
    /// The ACK received at node `0` as reception `1`, for exchange `2`, ended.
    AckEnd(usize, u64, u64),
    /// Node `0` has waited long enough for the ACK of exchange `1`'s latest
    /// attempt.
    AckTimeout(usize, u64),
    /// Stream `0` sends packet `1`.
    Stream(usize, u32),
    /// Node `0` powers off.
    Kill(usize),
    /// Node `0` powers back on with a fresh router.
    Revive(usize),
}

/// Per-node radio counters, mirroring `medium.py`'s `RadioStats`.
#[derive(Debug, Clone, Copy, Default)]
struct Stats {
    tx_frames: u64,
    tx_airtime_us: u64,
    rx_frames: u64,
    collisions: u64,
    jammed: u64,
    half_duplex_losses: u64,
    noise_losses: u64,
    queue_drops: u64,
    retries: u64,
    gave_up: u64,
    duplicates: u64,
}

/// One frame's life on a radio that resends (`scenario.py`'s `_Exchange`).
struct Exchange {
    /// Unique within a run, so a late event of an earlier one is recognised.
    id: u64,
    frame: Vec<u8>,
    /// Times it has been sent.
    attempts: u32,
}

struct Node {
    name: String,
    mac: Mac,
    driver: Driver,
    /// Its own alarm board: nodes sharing the process-wide one would coalesce
    /// each other's alarms.
    alarms: Arc<SharedBoard>,
    up: bool,
    /// Bumped on every power-off and reboot, so frames from or to a previous
    /// life are recognised as lost.
    epoch: u32,
    tick_us: u64,
    /// When it next ticks for a waiting re-flood, if one waits.
    wake_us: Option<u64>,
    /// Frames waiting for the air behind the one being sent.
    queue: VecDeque<Vec<u8>>,
    /// The frame at the head of the queue, waiting out its transmit delay.
    delayed: Option<Vec<u8>>,
    /// With `csma`, the frame at the head of the queue until it is
    /// acknowledged or given up on.
    exchange: Option<Exchange>,
    /// The last exchange each sender's frame was handed up from. A sender
    /// finishes one before it starts the next, so one per sender recognises
    /// every repeat.
    handed_up: BTreeMap<usize, u64>,
    /// Whether the radio is busy: sending a frame, or waiting out the delay
    /// before one.
    sending: bool,
    stats: Stats,
}

/// A radio that belongs to nobody on the mesh.
#[derive(Default)]
struct Attacker {
    /// When it finishes what it is sending or jamming.
    busy_until_us: u64,
    heard: Vec<Heard>,
}

/// A frame an attacker's radio received intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    /// When it ended, in microseconds.
    pub at_us: u64,
    /// How strong it was.
    pub rssi_dbm: i16,
    /// Its bytes on the air: destination, source and EtherType, then the
    /// payload. Nothing on a mesh is encrypted.
    pub frame: Vec<u8>,
}

struct Stream {
    src: usize,
    dst: usize,
    start_us: u64,
    rate_hz: f64,
    sent: u64,
    delivered: BTreeSet<u32>,
}

/// A running sandbox: the routers, the radio world around them, and a virtual
/// clock. Build with [`Engine::new`], advance with [`Engine::run_until`], read
/// with [`Engine::snapshot`].
pub struct Engine {
    now_us: u64,
    end_us: u64,
    trickle: TrickleConfig,
    features: LinkFeatures,
    /// The mesh's root of trust, or `None` when nobody signs anything.
    credentials: Option<Credentials>,
    nodes: Vec<Node>,
    attackers: Vec<Attacker>,
    streams: Vec<Stream>,
    medium: Medium,
    /// The most a radio waits at the head of its queue before sending, in
    /// microseconds (design 50 §3.2).
    tx_delay_us: f64,
    /// The one stream every fading and delivery draw comes from, as
    /// `Simulation._delivery_rng` is in Python.
    rng: Rng,
    /// `(time µs, insertion number, event)`: the insertion number makes
    /// same-instant events run in the order they were scheduled, so a run is
    /// a pure function of its scenario.
    queue: BinaryHeap<Reverse<(u64, u64, Event)>>,
    inserted: u64,
    /// Exchanges started, to number the next.
    exchanges: u64,
}

/// What the page draws at one instant. Counters are cumulative from the start
/// of the run; a page derives windowed rates (delivery ratio, frames/s,
/// channel busy share) by differencing two snapshots.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Snapshot {
    /// The virtual time this snapshot was taken at, in milliseconds.
    pub t_ms: u64,
    /// One entry per node, in scenario order.
    pub nodes: Vec<NodeView>,
    /// Every link a router has an estimate for, as that router sees it.
    pub links: Vec<LinkView>,
    /// One entry per stream, in scenario order.
    pub streams: Vec<StreamView>,
}

/// One node's state and radio counters.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NodeView {
    /// The node's scenario name.
    pub name: String,
    /// Whether it is powered on.
    pub up: bool,
    /// Originators its router reaches directly (`CentralRouter::neighbor_count`);
    /// 0 while it is powered off.
    pub neighbours: usize,
    /// Frames it put on the air.
    pub tx_frames: u64,
    /// Time it spent transmitting, in microseconds.
    pub tx_airtime_us: u64,
    /// Frames it received intact and handed to its router.
    pub rx_frames: u64,
    /// Receptions lost to overlapping frames.
    pub collisions: u64,
    /// Receptions lost to a jammer.
    pub jammed: u64,
    /// Receptions lost because it was transmitting at the time.
    pub half_duplex_losses: u64,
    /// Receptions that were alone on the air and lost to the channel anyway.
    pub noise_losses: u64,
    /// Frames dropped because its transmit queue was full.
    pub queue_drops: u64,
    /// Transmissions, counted in `tx_frames` too, that repeated a frame nobody
    /// acknowledged (`radio.csma`).
    pub retries: u64,
    /// Frames dropped because no attempt was acknowledged.
    pub gave_up: u64,
    /// Receptions of a frame it already had, resent because its ACK was lost.
    pub duplicates: u64,
}

/// A router's own estimate of the link it hears a neighbour on. A powered-off
/// node contributes none.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LinkView {
    /// The node holding the estimate.
    pub node: String,
    /// The neighbour it hears.
    pub neighbour: String,
    /// The router's EWMA link quality, `0..=255`, or `None` if unmeasured.
    pub quality: Option<u8>,
}

/// One stream's delivery and its current path.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StreamView {
    /// Sending node's name.
    pub src: String,
    /// Receiving node's name.
    pub dst: String,
    /// Packets the source's application has sent so far.
    pub sent: u64,
    /// Distinct packets that reached the destination's application.
    pub delivered: u64,
    /// The path a packet would walk right now, hop by hop through each
    /// router's own next-hop choice, from `src` to `dst`; `None` if it breaks
    /// anywhere (no route, or a loop).
    pub path: Option<Vec<String>>,
}

impl Engine {
    /// Build an engine from a scenario, validating it first. Fails with a
    /// reason a page can show.
    pub fn new(scenario: &Scenario) -> Result<Self, ScenarioError> {
        Self::build(scenario, None)
    }

    /// Build an engine whose nodes are enrolled in one mesh and refuse
    /// everyone else, as real nodes with certificates do.
    ///
    /// Every key comes from `secret` and none from the scenario's seed: the
    /// seed drives an invertible generator, and some of its draws can be
    /// observed on the air. Whoever knows `secret` can sign as any node. It
    /// changes every MAC, so a signed run is not the unsigned one plus
    /// signatures.
    pub fn signed(scenario: &Scenario, secret: &[u8; 32]) -> Result<Self, ScenarioError> {
        Self::build(scenario, Some(Credentials::new(secret)))
    }

    fn build(scenario: &Scenario, credentials: Option<Credentials>) -> Result<Self, ScenarioError> {
        scenario.validate()?;
        let [i_min_ms, i_max_ms] = scenario.router.trickle_ms;
        let trickle = TrickleConfig { i_min_ms, i_max_ms };
        let features = LinkFeatures {
            tx_keepalive: scenario
                .router
                .keepalive_ms
                .map(|interval_ms| KeepAliveConfig { interval_ms }),
            ..LinkFeatures::default()
        };
        let tick_us = (i_min_ms / TICK_DIVISOR).clamp(TICK_MS_RANGE.0, TICK_MS_RANGE.1) * 1000;
        let index_of = |name: &str| scenario.nodes.iter().position(|n| n.name == name);

        let mut engine = Self {
            now_us: 0,
            end_us: secs_to_us(scenario.duration_s),
            trickle,
            features,
            credentials,
            attackers: Vec::new(),
            nodes: Vec::with_capacity(scenario.nodes.len()),
            streams: Vec::new(),
            medium: Medium::new(
                &scenario.radio,
                &scenario.nodes,
                &scenario.jammers,
                scenario.seed,
            ),
            tx_delay_us: scenario.radio.tx_delay_ms * 1000.0,
            rng: Rng::new(scenario.seed),
            queue: BinaryHeap::new(),
            inserted: 0,
            exchanges: 0,
        };
        let [a, b, c, d, e] = auto_mac_prefix(scenario.mac_seed);
        for (idx, spec) in scenario.nodes.iter().enumerate() {
            // An unsigned node is numbered from 1, as the simulator numbers
            // them: a router's Trickle jitter is seeded from its MAC, so any
            // other numbering gives a node a different OGM schedule in each
            // engine (wf-dfgp). A signed node's MAC is the one its key's
            // certificate names, so numbering does not apply there, and the
            // Python simulator has no signed twin to keep parity with.
            // Validation caps nodes at 64, so the number fits a byte.
            let mac = match &engine.credentials {
                Some(credentials) => credentials.mac(idx),
                None => Mac([a, b, c, d, e, idx as u8 + 1]),
            };
            engine.nodes.push(Node {
                name: spec.name.clone(),
                mac,
                driver: engine.fresh_driver(idx, mac, 0),
                alarms: Arc::new(SharedBoard::new()),
                up: true,
                epoch: 0,
                tick_us,
                wake_us: None,
                queue: VecDeque::new(),
                delayed: None,
                exchange: None,
                handed_up: BTreeMap::new(),
                sending: false,
                stats: Stats::default(),
            });
            // Tick at boot, then on a grid of the node's own phase
            // (`Simulation._tick_proc`): a shared grid would key every node's
            // emissions to the same instants, and half-duplex nodes in
            // lockstep never hear each other.
            let mut phase_rng = Rng::new(scenario.seed ^ PHASE_STREAM.wrapping_mul(idx as u64 + 1));
            let phase_us = (phase_rng.uniform() * tick_us as f64) as u64;
            engine.schedule(0, Event::Tick(idx, false));
            engine.schedule(phase_us, Event::Tick(idx, true));
        }
        for spec in &scenario.streams {
            if let (Some(src), Some(dst)) = (index_of(&spec.src), index_of(&spec.dst)) {
                let start_us = secs_to_us(spec.start_s);
                engine.schedule(start_us, Event::Stream(engine.streams.len(), 0));
                engine.streams.push(Stream {
                    src,
                    dst,
                    start_us,
                    rate_hz: spec.rate_hz,
                    sent: 0,
                    delivered: BTreeSet::new(),
                });
            }
        }
        for spec in &scenario.events {
            let at_us = secs_to_us(spec.at_s);
            if let Some(n) = spec.kill.as_deref().and_then(index_of) {
                engine.schedule(at_us, Event::Kill(n));
            } else if let Some(n) = spec.revive.as_deref().and_then(index_of) {
                engine.schedule(at_us, Event::Revive(n));
            }
        }
        Ok(engine)
    }

    /// Put an attacker's radio at `(x, y)`, transmitting at `power_dbm`, and
    /// return its number. It shares the nodes' channel and their range, but it
    /// runs no router: what it sends is up to the caller, between two calls of
    /// [`run_until`](Self::run_until).
    ///
    /// An attacker that only listens leaves the run exactly as it was.
    pub fn add_attacker(&mut self, x: f64, y: f64, power_dbm: f64) -> Result<usize, ScenarioError> {
        if self.attackers.len() >= MAX_ATTACKERS {
            return Err(ScenarioError(format!(
                "the sandbox runs up to {MAX_ATTACKERS} attackers"
            )));
        }
        position("an attacker", x, y)?;
        let (lo, hi) = POWER_DBM_RANGE;
        within("attacker power_dbm", power_dbm, lo, hi)?;
        self.medium.add_attacker((x, y), power_dbm);
        self.attackers.push(Attacker::default());
        Ok(self.attackers.len() - 1)
    }

    /// Move attacker `a`, at once. How fast it may go is the caller's rule.
    pub fn move_attacker(&mut self, a: usize, x: f64, y: f64) -> Result<(), ScenarioError> {
        position("an attacker", x, y)?;
        if a >= self.attackers.len() {
            return Err(ScenarioError(format!("there is no attacker {a}")));
        }
        self.medium.place(self.nodes.len() + a, (x, y));
        Ok(())
    }

    /// Attacker `a` sends `frame` now, whatever is on the air. Returns how
    /// long that takes in microseconds, or `None` if it was still busy, does
    /// not exist, or the frame is empty or longer than a link carries.
    pub fn attacker_send(&mut self, a: usize, frame: &[u8]) -> Option<u64> {
        if frame.is_empty() || frame.len() > MAX_LINK_FRAME_LEN {
            return None;
        }
        let airtime_us = self.medium.airtime_us(frame.len());
        self.occupy(a, airtime_us)?;
        let end_us = self.now_us + airtime_us;
        for (dst, id) in self.transmit(self.nodes.len() + a, airtime_us, Rc::from(frame)) {
            self.schedule(end_us, Event::RxEnd(dst, id));
        }
        Some(airtime_us)
    }

    /// Attacker `a` makes noise for `duration_us` from now. Returns whether it
    /// did: not if it was still busy, does not exist, or `duration_us` is 0
    /// (a jam of no time would leave the radio free and still be counted
    /// against every reception on the air).
    pub fn attacker_jam(&mut self, a: usize, duration_us: u64) -> bool {
        if duration_us == 0 || self.occupy(a, duration_us).is_none() {
            return false;
        }
        let radio = self.nodes.len() + a;
        self.medium
            .jam(radio, self.now_us, self.now_us.saturating_add(duration_us));
        true
    }

    /// Every frame attacker `a` has received since this was last asked.
    pub fn take_heard(&mut self, a: usize) -> Vec<Heard> {
        self.attackers
            .get_mut(a)
            .map(|attacker| std::mem::take(&mut attacker.heard))
            .unwrap_or_default()
    }

    /// Claim attacker `a`'s radio for `duration_us`, if it is free.
    fn occupy(&mut self, a: usize, duration_us: u64) -> Option<()> {
        let attacker = self.attackers.get_mut(a)?;
        if attacker.busy_until_us > self.now_us {
            return None;
        }
        attacker.busy_until_us = self.now_us.saturating_add(duration_us);
        Some(())
    }

    /// The virtual clock, in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.now_us / 1000
    }

    /// When the run ends (the scenario's `duration_s`), in milliseconds,
    /// rounded up so `run_until(end_ms())` always reaches the end.
    pub fn end_ms(&self) -> u64 {
        self.end_us.div_ceil(1000)
    }

    /// Advance the virtual clock to `t_ms` (at most the scenario's
    /// `duration_s`), processing every event strictly before it. A `t_ms` at
    /// or before the current time does nothing.
    pub fn run_until(&mut self, t_ms: u64) {
        let target_us = t_ms.saturating_mul(1000).min(self.end_us);
        while let Some(&Reverse((at_us, _, event))) = self.queue.peek() {
            if at_us >= target_us {
                break;
            }
            self.queue.pop();
            self.now_us = at_us;
            self.handle(event);
        }
        self.now_us = self.now_us.max(target_us);
    }

    /// What the page draws now.
    pub fn snapshot(&self) -> Snapshot {
        let name_of = |mac: Mac| {
            self.nodes
                .iter()
                .find(|n| n.mac == mac)
                .map(|n| n.name.clone())
        };
        let nodes = self
            .nodes
            .iter()
            .map(|n| NodeView {
                name: n.name.clone(),
                up: n.up,
                // A dead node's router keeps its tables frozen until the
                // revive rebuilds it; the page must not draw them as live.
                neighbours: if n.up {
                    n.driver.router().neighbor_count()
                } else {
                    0
                },
                tx_frames: n.stats.tx_frames,
                tx_airtime_us: n.stats.tx_airtime_us,
                rx_frames: n.stats.rx_frames,
                collisions: n.stats.collisions,
                jammed: n.stats.jammed,
                half_duplex_losses: n.stats.half_duplex_losses,
                noise_losses: n.stats.noise_losses,
                queue_drops: n.stats.queue_drops,
                retries: n.stats.retries,
                gave_up: n.stats.gave_up,
                duplicates: n.stats.duplicates,
            })
            .collect();
        let links = self
            .nodes
            .iter()
            .filter(|n| n.up)
            .flat_map(|n| {
                n.driver
                    .router()
                    .link_quality_records()
                    .iter()
                    .filter_map(move |r| {
                        Some(LinkView {
                            node: n.name.clone(),
                            neighbour: name_of(r.neighbor)?,
                            quality: r.ewma_quality,
                        })
                    })
            })
            .collect();
        let streams = self
            .streams
            .iter()
            .map(|s| StreamView {
                src: self
                    .nodes
                    .get(s.src)
                    .map(|n| n.name.clone())
                    .unwrap_or_default(),
                dst: self
                    .nodes
                    .get(s.dst)
                    .map(|n| n.name.clone())
                    .unwrap_or_default(),
                sent: s.sent,
                delivered: s.delivered.len() as u64,
                path: self.path(s.src, s.dst),
            })
            .collect();
        Snapshot {
            t_ms: self.now_ms(),
            nodes,
            links,
            streams,
        }
    }

    /// The path `src`'s traffic to `dst` walks now, through each router's own
    /// best next hop (`Simulation.route_path`); `None` if it breaks or loops.
    fn path(&self, src: usize, dst: usize) -> Option<Vec<String>> {
        let dst_mac = self.nodes.get(dst)?.mac;
        let mut hops = vec![src];
        let mut at = src;
        while at != dst {
            let next_mac = self
                .nodes
                .get(at)?
                .driver
                .router()
                .originator_table()
                .find(|r| r.neighbor_ident == dst_mac)?
                .best_next_hop?;
            let next = self.nodes.iter().position(|n| n.mac == next_mac)?;
            if hops.contains(&next) {
                return None;
            }
            hops.push(next);
            at = next;
        }
        Some(
            hops.iter()
                .filter_map(|&i| self.nodes.get(i).map(|n| n.name.clone()))
                .collect(),
        )
    }

    /// Node `n`'s router as it comes up in boot epoch `epoch`.
    fn fresh_driver(&self, n: usize, mac: Mac, epoch: u32) -> Driver {
        let mut driver = Driver::new(mac, &[self.trickle], &[self.features], &["radio"]);
        driver.pace_refloods(&[self.medium.speed()]);
        if let Some(credentials) = &self.credentials {
            credentials.install(&mut driver, n, epoch);
        }
        driver
    }

    /// Queue `event` at `at_us`, unless that is past the end of the run.
    fn schedule(&mut self, at_us: u64, event: Event) {
        if at_us > self.end_us {
            return;
        }
        self.queue.push(Reverse((at_us, self.inserted, event)));
        self.inserted += 1;
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Tick(n, chain) => {
                if chain && let Some(node) = self.nodes.get(n) {
                    let next = self.now_us + node.tick_us;
                    self.schedule(next, Event::Tick(n, true));
                }
                self.tick(n);
            }
            Event::Wake(n) => {
                // An earlier wake may have replaced this one.
                if let Some(node) = self.nodes.get_mut(n)
                    && node.wake_us == Some(self.now_us)
                {
                    node.wake_us = None;
                    self.tick(n);
                }
            }
            Event::TxStart(n, epoch) => self.tx_start(n, epoch),
            Event::TxDone(n, epoch) => self.tx_done(n, epoch),
            Event::RxEnd(n, id) => self.rx_end(n, id),
            Event::Contend(n, epoch) => self.contend_end(n, epoch),
            Event::AckStart(n, epoch, exchange) => self.ack_start(n, epoch, exchange),
            Event::AckEnd(n, id, exchange) => self.ack_end(n, id, exchange),
            Event::AckTimeout(n, exchange) => self.ack_timeout(n, exchange),
            Event::Stream(s, seq) => self.stream_send(s, seq),
            Event::Kill(n) => {
                if let Some(node) = self.nodes.get_mut(n)
                    && node.up
                {
                    node.up = false;
                    node.epoch += 1;
                    node.queue.clear();
                    node.delayed = None;
                    node.exchange = None;
                    node.sending = false;
                    self.medium.stop_listening(n);
                }
            }
            Event::Revive(n) => {
                let Some((mac, epoch)) = self
                    .nodes
                    .get(n)
                    .map(|node| (node.mac, node.epoch + u32::from(node.up)))
                else {
                    return;
                };
                let driver = self.fresh_driver(n, mac, epoch);
                if let Some(node) = self.nodes.get_mut(n) {
                    // Reviving a node that is up reboots it.
                    if node.up {
                        node.epoch += 1;
                        node.queue.clear();
                        node.delayed = None;
                        node.exchange = None;
                        node.sending = false;
                        self.medium.stop_listening(n);
                    }
                    node.driver = driver;
                    node.up = true;
                }
                self.tick(n);
            }
        }
    }

    /// `Simulation._tick_node`: tick the router, put what it staged on the
    /// air, and count what it delivered locally.
    fn tick(&mut self, n: usize) {
        let now = Duration::from_micros(self.now_us);
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        if !node.up {
            return;
        }
        let alarms = Arc::clone(&node.alarms);
        with_board(&alarms, || node.driver.tick(now));
        // Rounded up, so the re-flood is due when the wake runs.
        let wake_us = node
            .driver
            .next_reflood_after(now)
            .map(|after| self.now_us + after.as_nanos().div_ceil(1000) as u64)
            .filter(|&at_us| node.wake_us.is_none_or(|next_us| at_us < next_us));
        if wake_us.is_some() {
            node.wake_us = wake_us;
        }
        let mut frames = Vec::new();
        while let Some(frame) = node.driver.poll_egress(0) {
            frames.push(frame);
        }
        let mut payloads = Vec::new();
        while let Some(payload) = node.driver.poll_local() {
            payloads.push(payload);
        }
        if let Some(at_us) = wake_us {
            self.schedule(at_us, Event::Wake(n));
        }
        for frame in frames {
            self.enqueue(n, frame);
        }
        for payload in payloads {
            self.count_delivery(n, &payload);
        }
    }

    /// `Simulation._enqueue`: to the head of the queue if the radio is idle,
    /// into its bounded queue otherwise.
    fn enqueue(&mut self, n: usize, frame: Vec<u8>) {
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        if !node.sending {
            self.head_of_queue(n, frame);
        } else if node.queue.len() < QUEUE_LIMIT {
            node.queue.push_back(frame);
        } else {
            node.stats.queue_drops += 1;
        }
    }

    /// `frame` has reached the head of node `n`'s queue: wait `U(0,
    /// tx_delay)`, then send it (design 50 §3.2). The radio is busy while it
    /// waits, so nothing overtakes the frame. The delay is drawn from the
    /// delivery stream, and not at all when it is zero. With `csma` it waits
    /// for the channel instead (design 56 §3.2).
    fn head_of_queue(&mut self, n: usize, frame: Vec<u8>) {
        if let Some(csma) = self.medium.csma() {
            let Some(node) = self.nodes.get_mut(n) else {
                return;
            };
            self.exchanges += 1;
            node.sending = true;
            node.exchange = Some(Exchange {
                id: self.exchanges,
                frame,
                attempts: 0,
            });
            self.contend(n, &csma);
            return;
        }
        if self.tx_delay_us <= 0.0 {
            self.start_tx(n, frame);
            return;
        }
        let delay_us = (self.rng.uniform() * self.tx_delay_us) as u64;
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        node.sending = true;
        node.delayed = Some(frame);
        let epoch = node.epoch;
        self.schedule(self.now_us + delay_us, Event::TxStart(n, epoch));
    }

    fn tx_start(&mut self, n: usize, epoch: u32) {
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        // Killed or rebooted while it waited: the frame died with that life.
        if node.epoch != epoch {
            return;
        }
        if let Some(frame) = node.delayed.take() {
            self.start_tx(n, frame);
        }
    }

    /// Draw a backoff for node `n`'s frame and start listening
    /// (`Simulation._await_channel`).
    fn contend(&mut self, n: usize, csma: &Csma) {
        let Some(node) = self.nodes.get(n) else {
            return;
        };
        let epoch = node.epoch;
        let failed = node.exchange.as_ref().map_or(0, |x| x.attempts);
        let slots = (self.rng.uniform() * f64::from(csma.window(failed) + 1)) as u32;
        if let Some(at_us) = self.medium.listen(n, self.now_us, slots) {
            self.schedule(at_us, Event::Contend(n, epoch));
        }
    }

    fn contend_end(&mut self, n: usize, epoch: u32) {
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        if node.epoch != epoch {
            return;
        }
        match self.medium.judge(n, self.now_us) {
            Some(Verdict::AskAt(at_us)) => self.schedule(at_us, Event::Contend(n, epoch)),
            Some(Verdict::Send) => {
                let Some(exchange) = node.exchange.as_mut() else {
                    return;
                };
                exchange.attempts += 1;
                node.stats.retries += u64::from(exchange.attempts > 1);
                let frame = exchange.frame.clone();
                self.start_tx(n, frame);
            }
            None => {}
        }
    }

    /// `Simulation._acknowledge`: node `n` answers a frame it decoded one SIFS
    /// ago. An ACK is airtime, not a frame.
    fn ack_start(&mut self, n: usize, epoch: u32, exchange: u64) {
        let Some(csma) = self.medium.csma() else {
            return;
        };
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        if !node.up || node.epoch != epoch {
            return;
        }
        node.stats.tx_airtime_us += csma.ack_us;
        for (dst, id) in self.transmit(n, csma.ack_us, Rc::from([])) {
            self.schedule(self.now_us + csma.ack_us, Event::AckEnd(dst, id, exchange));
        }
    }

    /// An ACK ended at node `n`. Losing one is not counted: it shows as a
    /// retry.
    fn ack_end(&mut self, n: usize, id: u64, exchange: u64) {
        let outcome = self.settle(n, id);
        let waiting = self
            .nodes
            .get(n)
            .and_then(|node| node.exchange.as_ref())
            .is_some_and(|x| x.id == exchange);
        if waiting && matches!(outcome, Outcome::Delivered { .. }) {
            self.finish_frame(n);
        }
    }

    fn ack_timeout(&mut self, n: usize, exchange: u64) {
        let Some(csma) = self.medium.csma() else {
            return;
        };
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        // Acknowledged since, or given up with the node's previous life.
        let Some(attempts) = node
            .exchange
            .as_ref()
            .filter(|x| x.id == exchange)
            .map(|x| x.attempts)
        else {
            return;
        };
        if attempts < csma.attempts {
            self.contend(n, &csma);
        } else {
            node.stats.gave_up += 1;
            self.finish_frame(n);
        }
    }

    /// Node `n`'s radio is done with its frame: on to the next.
    fn finish_frame(&mut self, n: usize) {
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        node.exchange = None;
        node.sending = false;
        if let Some(frame) = node.queue.pop_front() {
            self.head_of_queue(n, frame);
        }
    }

    /// Every radio's boot epoch and power state, attackers after the nodes. An
    /// attacker never reboots.
    fn power(&self) -> (Vec<u32>, Vec<bool>) {
        self.nodes
            .iter()
            .map(|node| (node.epoch, node.up))
            .chain(self.attackers.iter().map(|_| (0, true)))
            .unzip()
    }

    /// Put `frame` on the air from radio `n` for `airtime_us`.
    fn transmit(&mut self, n: usize, airtime_us: u64, frame: Rc<[u8]>) -> Vec<(usize, u64)> {
        let (epochs, up) = self.power();
        self.medium.transmit(
            n,
            self.now_us,
            airtime_us,
            frame,
            &epochs,
            &up,
            &mut self.rng,
        )
    }

    /// Decide reception `id` at radio `n`, which ends now.
    fn settle(&mut self, n: usize, id: u64) -> Outcome {
        let (epochs, up) = self.power();
        self.medium.settle(n, id, &epochs, &up, &mut self.rng)
    }

    fn start_tx(&mut self, n: usize, frame: Vec<u8>) {
        let airtime_us = self.medium.airtime_us(frame.len());
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        node.sending = true;
        node.stats.tx_frames += 1;
        node.stats.tx_airtime_us += airtime_us;
        let epoch = node.epoch;
        let opened = self.transmit(n, airtime_us, Rc::from(frame));
        let end_us = self.now_us + airtime_us;
        for (dst, id) in opened {
            self.schedule(end_us, Event::RxEnd(dst, id));
        }
        self.schedule(end_us, Event::TxDone(n, epoch));
    }

    fn tx_done(&mut self, n: usize, epoch: u32) {
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        // A frame from a previous life: whatever the node is doing now is not
        // this transmission's business.
        if node.epoch != epoch {
            return;
        }
        if let Some(csma) = self.medium.csma()
            && let Some(exchange) = node.exchange.as_ref()
            && wants_ack(&exchange.frame)
        {
            let timeout = Event::AckTimeout(n, exchange.id);
            self.schedule(self.now_us + csma.ack_timeout_us(), timeout);
            return;
        }
        self.finish_frame(n);
    }

    fn rx_end(&mut self, n: usize, id: u64) {
        let sensed = self.medium.sensed_reception(n, id);
        let outcome = self.settle(n, id);
        if let Some(attacker) = n
            .checked_sub(self.nodes.len())
            .and_then(|a| self.attackers.get_mut(a))
        {
            if let Outcome::Delivered { frame, metrics, .. } = outcome {
                attacker.heard.push(Heard {
                    at_us: self.now_us,
                    rssi_dbm: metrics.rssi_dbm.unwrap_or_default(),
                    frame: frame.to_vec(),
                });
            }
            return;
        }
        if let Some(csma) = self.medium.csma() {
            match &outcome {
                Outcome::Delivered { src, frame, .. } if wants_ack(frame) => {
                    if self.exchange_frame(n, *src, frame, &csma) {
                        return;
                    }
                }
                // It cannot tell whose the frame was, so it leaves room for an
                // ACK in case somebody else owes one (802.11's EIFS).
                Outcome::Lost(Loss::Collision | Loss::Jammed | Loss::Noise) if sensed => {
                    self.medium.reserve_ack(n, self.now_us);
                }
                _ => {}
            }
        }
        let Some(node) = self.nodes.get_mut(n) else {
            return;
        };
        let stats = &mut node.stats;
        match outcome {
            Outcome::Delivered { frame, metrics, .. } => {
                stats.rx_frames += 1;
                // Refused if it does not parse, which only an attacker's can
                // fail to. A real shell drops it the same way.
                let _ = node.driver.push_rx(0, metrics, &frame);
                // Process it now, as a shell's `handle_link_result` does,
                // rather than at the next tick (design 50 §3.1).
                self.tick(n);
            }
            Outcome::Lost(Loss::Outage) => {}
            Outcome::Lost(Loss::HalfDuplex) => stats.half_duplex_losses += 1,
            Outcome::Lost(Loss::Collision) => stats.collisions += 1,
            Outcome::Lost(Loss::Jammed) => stats.jammed += 1,
            Outcome::Lost(Loss::Noise) => stats.noise_losses += 1,
        }
    }

    /// Node `n`'s radio decoded a unicast frame from `src`: it leaves room for
    /// the ACK, sends it if the frame was for this node, and says whether it
    /// had handed the same frame up before.
    fn exchange_frame(&mut self, n: usize, src: usize, frame: &[u8], csma: &Csma) -> bool {
        self.medium.reserve_ack(n, self.now_us);
        // The sender holds the exchange until its ACK arrives or times out,
        // both later than now.
        let Some(exchange) = self
            .nodes
            .get(src)
            .and_then(|sender| sender.exchange.as_ref())
            .map(|x| x.id)
        else {
            return false;
        };
        let Some(node) = self.nodes.get_mut(n) else {
            return false;
        };
        let epoch = node.epoch;
        let mine = frame.starts_with(&node.mac.0);
        let duplicate = node.handed_up.insert(src, exchange) == Some(exchange);
        node.stats.duplicates += u64::from(duplicate);
        if mine {
            self.schedule(
                self.now_us + csma.sifs_us,
                Event::AckStart(n, epoch, exchange),
            );
        }
        duplicate
    }

    /// `Simulation._stream_proc`: count the packet as sent even when the
    /// source is down (the application tried), and hand it to the source's
    /// router when it is up.
    fn stream_send(&mut self, s: usize, seq: u32) {
        let Some(stream) = self.streams.get_mut(s) else {
            return;
        };
        stream.sent += 1;
        let (src, dst) = (stream.src, stream.dst);
        let next_us = stream.start_us + secs_to_us(f64::from(seq + 1) / stream.rate_hz);
        self.schedule(next_us, Event::Stream(s, seq + 1));

        let Some(dst_mac) = self.nodes.get(dst).map(|n| n.mac) else {
            return;
        };
        let mut payload = Vec::with_capacity(FLOW_PAYLOAD_LEN);
        payload.extend_from_slice(FLOW_MAGIC);
        // Validation caps streams at 8, so the index fits the u16 flow id.
        payload.extend_from_slice(&(s as u16).to_be_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        if let Some(node) = self.nodes.get_mut(src)
            && node.up
        {
            node.driver.queue_local_send(dst_mac, &payload);
        }
    }

    /// Count a stream packet the application at node `n` received
    /// (`traffic.py`'s `decode_payload`). Anything else is ignored.
    fn count_delivery(&mut self, n: usize, payload: &[u8]) {
        if payload.len() != FLOW_PAYLOAD_LEN || !payload.starts_with(FLOW_MAGIC) {
            return;
        }
        let flow = u16::from_be_bytes([payload[6], payload[7]]) as usize;
        let seq = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
        if let Some(stream) = self.streams.get_mut(flow)
            && stream.dst == n
        {
            stream.delivered.insert(seq);
        }
    }
}

/// Seconds to whole microseconds. Validation bounds every input, so this
/// never saturates in practice.
fn secs_to_us(seconds: f64) -> u64 {
    libm::round(seconds * 1e6) as u64
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::scenario::NodeSpec;
    use crate::scenario::Radio;
    use crate::scenario::RouterSettings;
    use crate::scenario::StreamSpec;

    /// Two nodes in range, `a` streaming to `b` at 50 Hz under a 100 ms
    /// transmit delay, so `a`'s radio spends most of its time waiting.
    fn busy_pair() -> Scenario {
        let node = |name: &str, x: f64| NodeSpec {
            name: name.into(),
            x,
            y: 0.0,
        };
        Scenario {
            schema: 1,
            seed: 3,
            duration_s: 30.0,
            radio: Radio {
                tx_power_dbm: 20.0,
                max_range_m: 300.0,
                freq_hz: 2.4e9,
                bitrate_bps: 250_000.0,
                capture_db: 6.0,
                noise_sigma_db: 1.5,
                delivery_steepness: 0.3,
                tx_delay_ms: 100.0,
                csma: None,
            },
            router: RouterSettings {
                trickle_ms: [1000, 8000],
                keepalive_ms: None,
            },
            nodes: vec![node("a", 0.0), node("b", 200.0)],
            jammers: vec![],
            streams: vec![StreamSpec {
                src: "a".into(),
                dst: "b".into(),
                rate_hz: 50.0,
                start_s: 2.0,
            }],
            events: vec![],
            mac_seed: None,
        }
    }

    /// An engine at the first instant after 10 s where node `a` holds a frame
    /// waiting out its delay, and the boot epoch that frame belongs to.
    fn waiting_engine() -> (Engine, u32) {
        let mut e = Engine::new(&busy_pair()).unwrap();
        let mut t_ms = 10_000;
        while e.nodes[0].delayed.is_none() {
            t_ms += 1;
            e.run_until(t_ms);
        }
        let epoch = e.nodes[0].epoch;
        (e, epoch)
    }

    /// Design 50 §5: killing a node drops the frame it was waiting to send,
    /// so the wait's `TxStart` puts nothing on the air.
    #[test]
    fn a_kill_during_the_wait_drops_the_frame() {
        let (mut e, epoch) = waiting_engine();
        let sent = e.nodes[0].stats.tx_frames;
        e.handle(Event::Kill(0));
        assert!(e.nodes[0].delayed.is_none(), "the dead node kept its frame");
        e.handle(Event::TxStart(0, epoch));
        assert_eq!(e.nodes[0].stats.tx_frames, sent, "a dead node sent");
    }

    /// Design 50 §5: a reboot drops the frame the old life was waiting to
    /// send. The fresh router stages its own first frame at once, with its own
    /// draw; the old life's `TxStart` must not send that one early either.
    #[test]
    fn a_reboot_during_the_wait_drops_the_frame() {
        let (mut e, old_epoch) = waiting_engine();
        let old_frame = e.nodes[0].delayed.clone().unwrap();
        let sent = e.nodes[0].stats.tx_frames;
        e.handle(Event::Revive(0));
        assert_ne!(e.nodes[0].epoch, old_epoch);
        assert_ne!(
            e.nodes[0].delayed.as_ref(),
            Some(&old_frame),
            "the old life's frame survived the reboot"
        );
        let fresh = e.nodes[0].delayed.clone();
        e.handle(Event::TxStart(0, old_epoch));
        assert_eq!(e.nodes[0].stats.tx_frames, sent, "the old wait sent");
        assert_eq!(e.nodes[0].delayed, fresh, "the old wait took the new frame");
    }

    /// wf-dfgp: the nodes take the simulator's automatic MACs, numbered from 1
    /// in file order (`Simulation.__init__`'s `enumerate(node_list, start=1)`
    /// in `scenario.py`). A router seeds its Trickle jitter from its MAC alone
    /// (`batman::engine::jitter_seed`), so a node numbered differently runs a
    /// different OGM schedule from its twin in the other engine, and does so
    /// in every seed: the two engines then disagree on any scene whose result
    /// depends on when OGMs go out, by more than chance.
    #[test]
    fn nodes_take_the_simulators_macs() {
        let e = Engine::new(&busy_pair()).unwrap();
        let macs: Vec<[u8; 6]> = e.nodes.iter().map(|n| n.mac.0).collect();
        assert_eq!(macs, [[0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]]);
    }

    /// wf-k9ff: with a `mac_seed` every unsigned node takes the simulator's
    /// prefix for that seed (pinned in `sim/tests/test_mac_seed.py`), still
    /// numbered from 1, so a run's seed can reach a router's Trickle jitter
    /// and both engines draw the same OGM schedule for it.
    #[test]
    fn a_mac_seed_draws_the_simulators_prefix() {
        let e = Engine::new(&Scenario {
            mac_seed: Some(7),
            ..busy_pair()
        })
        .unwrap();
        let macs: Vec<[u8; 6]> = e.nodes.iter().map(|n| n.mac.0).collect();
        assert_eq!(
            macs,
            [[0x02, 161, 168, 245, 241, 1], [0x02, 161, 168, 245, 241, 2]]
        );
        let zero = Engine::new(&Scenario {
            mac_seed: Some(0),
            ..busy_pair()
        })
        .unwrap();
        assert_eq!(zero.nodes[0].mac.0, [0x02, 208, 188, 35, 37, 1]);
    }

    /// A signed run's every life of a node seeds its session from a boot
    /// number no earlier life used: a kill then a revive, and a revive of a
    /// node that is up.
    #[test]
    fn every_life_of_a_signed_node_takes_a_new_boot() {
        let mut e = Engine::signed(&busy_pair(), &[7; 32]).unwrap();
        e.run_until(500);
        e.handle(Event::Kill(0));
        e.handle(Event::Revive(0));
        e.handle(Event::Revive(0));
        let boots: Vec<u32> = e
            .credentials
            .as_ref()
            .unwrap()
            .installed()
            .into_iter()
            .filter_map(|(n, boot)| (n == 0).then_some(boot))
            .collect();
        assert_eq!(boots.len(), 3, "one install per life: {boots:?}");
        let distinct: std::collections::BTreeSet<_> = boots.iter().collect();
        assert_eq!(distinct.len(), boots.len(), "a boot repeated: {boots:?}");
    }
}
