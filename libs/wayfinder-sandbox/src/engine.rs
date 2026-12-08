//! The event loop: nodes, the shared medium, streams and events.

use serde::Serialize;

use crate::scenario::Scenario;
use crate::scenario::ScenarioError;

/// A running sandbox: the routers, the radio world around them, and a virtual
/// clock. Build with [`Engine::new`], advance with [`Engine::run_until`], read
/// with [`Engine::snapshot`].
pub struct Engine {}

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
    /// Originators its router reaches directly (`CentralRouter::neighbor_count`).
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
}

/// A router's own estimate of the link it hears a neighbour on.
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
        let _ = scenario;
        todo!()
    }

    /// The virtual clock, in milliseconds.
    pub fn now_ms(&self) -> u64 {
        todo!()
    }

    /// Advance the virtual clock to `t_ms` (at most the scenario's
    /// `duration_s`), processing every event before it.
    pub fn run_until(&mut self, t_ms: u64) {
        let _ = t_ms;
        todo!()
    }

    /// What the page draws now.
    pub fn snapshot(&self) -> Snapshot {
        todo!()
    }
}
