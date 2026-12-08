//! The scenario format (design 42 §3.3): one versioned JSON document shared by
//! the editor, this engine and the Python simulator.
//!
//! A scenario is untrusted input — a shared link is attacker-chosen JSON — so
//! [`Scenario::validate`] bounds it by the §3.4 limits and rejects every
//! non-finite number *before* [`Engine::new`](crate::Engine::new) allocates
//! anything for it.

use core::fmt;

use serde::Deserialize;
use serde::Serialize;

/// The only schema version this engine reads.
pub const SCHEMA_VERSION: u32 = 1;
/// Most nodes a scenario may place (§3.4).
pub const MAX_NODES: usize = 64;
/// Most jammers a scenario may place (§3.4).
pub const MAX_JAMMERS: usize = 8;
/// Most streams a scenario may run (§3.4).
pub const MAX_STREAMS: usize = 8;
/// Most kill/revive events a scenario may schedule. Not a §3.4 limit, which
/// names none; 4 per node is more than any story the page tells.
pub const MAX_EVENTS: usize = 4 * MAX_NODES;
/// Longest run a scenario may ask for, in simulated seconds (§3.4).
pub const MAX_DURATION_S: f64 = 600.0;
/// Fastest stream rate. With [`MAX_STREAMS`] and [`MAX_DURATION_S`] this caps
/// a run at 480 000 application packets, which bounds the worst a hand-edited
/// fragment can make a visitor's tab do.
pub const MAX_RATE_HZ: f64 = 100.0;
/// Slowest bit rate. A frame of [`MAX_LINK_FRAME_LEN`] at this rate is on the
/// air for about two minutes, already absurd; below it a frame's airtime
/// stops fitting the run at all.
///
/// [`MAX_LINK_FRAME_LEN`]: wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN
pub const MIN_BITRATE_BPS: f64 = 100.0;
/// Bounds on a Trickle interval or keep-alive period, in milliseconds. The
/// floor is the engine's finest tick; the ceiling is the longest run.
pub const INTERVAL_MS_RANGE: (u64, u64) = (10, 600_000);
/// Bounds on a coordinate, in metres: ±100 km is far past any radio range the
/// format can express and keeps every distance comfortably finite.
pub const MAX_COORD_M: f64 = 100_000.0;
/// Bounds on any power in dBm (transmit or jammer).
pub const POWER_DBM_RANGE: (f64, f64) = (-50.0, 60.0);

/// A whole sandbox design. Field names and units are the wire format; see the
/// example in design 42 §3.3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Format version; must be [`SCHEMA_VERSION`].
    pub schema: u32,
    /// Seeds every random draw in the run (fading, delivery, tick phases).
    pub seed: u64,
    /// How long the run lasts, in simulated seconds, `(0, 600]`.
    pub duration_s: f64,
    /// The one shared radio channel every node is on.
    pub radio: Radio,
    /// Router settings every node runs with.
    pub router: RouterSettings,
    /// The nodes, each a real router. Names must be unique and non-empty.
    pub nodes: Vec<NodeSpec>,
    /// Noise sources.
    #[serde(default)]
    pub jammers: Vec<JammerSpec>,
    /// Constant-rate application streams; delivery is counted from these.
    #[serde(default)]
    pub streams: Vec<StreamSpec>,
    /// Kill and revive events.
    #[serde(default)]
    pub events: Vec<EventSpec>,
}

/// The shared channel: a free-space-path-loss radio on a fixed-rate medium.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Radio {
    /// Every node's transmit power, in dBm.
    pub tx_power_dbm: f64,
    /// Hard range cut-off in metres: beyond it a frame neither arrives nor
    /// interferes.
    pub max_range_m: f64,
    /// Carrier frequency in Hz, for path loss.
    pub freq_hz: f64,
    /// The medium's bit rate; a frame of `n` bytes is on the air for
    /// `8 n / bitrate_bps` seconds.
    pub bitrate_bps: f64,
    /// How far, in dB, a frame must out-power the sum of everything
    /// overlapping it (frames and jammers) to survive.
    pub capture_db: f64,
    /// Per-frame RSSI jitter (Gaussian sigma), in dB. Default 1.5, as
    /// `FreeSpacePathLoss.noise_sigma_db`.
    #[serde(default = "Radio::default_noise_sigma_db")]
    pub noise_sigma_db: f64,
    /// Width of the delivery "waterfall", in 1/dB. Default 0.3, as
    /// `FreeSpacePathLoss.delivery_steepness`.
    #[serde(default = "Radio::default_delivery_steepness")]
    pub delivery_steepness: f64,
}

impl Radio {
    fn default_noise_sigma_db() -> f64 {
        1.5
    }

    fn default_delivery_steepness() -> f64 {
        0.3
    }
}

/// The router configuration every node shares.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterSettings {
    /// The OGM Trickle schedule, `[i_min_ms, i_max_ms]`.
    pub trickle_ms: [u64; 2],
    /// Keep-alive period in milliseconds, or `null` for none.
    #[serde(default)]
    pub keepalive_ms: Option<u64>,
}

/// One node on the plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSpec {
    /// Unique, non-empty name; streams and events refer to it.
    pub name: String,
    /// Position east, in metres.
    pub x: f64,
    /// Position north, in metres.
    pub y: f64,
}

/// A continuous noise jammer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JammerSpec {
    /// Position east, in metres.
    pub x: f64,
    /// Position north, in metres.
    pub y: f64,
    /// Radiated power, in dBm.
    pub power_dbm: f64,
    /// When it switches on, in seconds. Default 0.
    #[serde(default)]
    pub on_s: f64,
    /// When it switches off, in seconds, or `null` to stay on.
    #[serde(default)]
    pub off_s: Option<f64>,
}

/// A constant-rate stream of sequence-numbered packets from `src` to `dst`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamSpec {
    /// Sending node's name.
    pub src: String,
    /// Receiving node's name. May equal `src`.
    pub dst: String,
    /// Packets per second, `(0, 100]`.
    pub rate_hz: f64,
    /// When the first packet is sent, in seconds.
    #[serde(default)]
    pub start_s: f64,
}

/// A scheduled event: exactly one of `kill` or `revive`, naming a node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventSpec {
    /// When it happens, in seconds. Events after `duration_s` are ignored.
    pub at_s: f64,
    /// Power this node off: it neither sends nor hears.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill: Option<String>,
    /// Power this node back on with a fresh router (a reboot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revive: Option<String>,
}

/// Why a scenario was refused, in words a page can show a visitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioError(pub String);

impl fmt::Display for ScenarioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScenarioError {}

impl Scenario {
    /// Parse and [`validate`](Self::validate) a scenario document.
    pub fn from_json(json: &str) -> Result<Self, ScenarioError> {
        let scenario: Self = serde_json::from_str(json)
            .map_err(|e| ScenarioError(format!("not a valid scenario: {e}")))?;
        scenario.validate()?;
        Ok(scenario)
    }

    /// Check every bound the engine relies on: the §3.4 limits, finite
    /// numbers, unique node names, and that streams and events name nodes
    /// that exist.
    pub fn validate(&self) -> Result<(), ScenarioError> {
        todo!()
    }
}
