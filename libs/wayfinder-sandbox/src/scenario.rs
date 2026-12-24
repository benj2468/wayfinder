//! The scenario format (design 42 §3.3): one versioned JSON document shared by
//! the editor, this engine and the Python simulator.
//!
//! A scenario is untrusted input — a shared link is attacker-chosen JSON — so
//! [`Scenario::validate`] bounds it by the §3.4 limits and rejects every
//! non-finite number *before* [`Engine::new`](crate::Engine::new) allocates
//! anything for it.
//!
//! The Python simulator's loader (`sim/src/wayfinder_sim/sandbox.py`) reads the
//! same format and mirrors these bounds, so a file refused here is refused
//! there: a change to one is a change to the pair (design 42 §5).

use core::fmt;

use serde::Deserialize;
use serde::Serialize;

use crate::csma::CsmaPreset;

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
/// Longest transmit delay a radio may draw, in milliseconds (design 50 §3.2).
/// Ten times the default; past it the delay, not the medium, would decide
/// what a visitor sees.
pub const MAX_TX_DELAY_MS: f64 = 100.0;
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
    /// When set, the nodes' automatic MACs take a prefix drawn from it rather
    /// than `02:00:00:00:00`, as `Simulation(mac_seed=…)` does (wf-k9ff). A
    /// router seeds its Trickle jitter from its MAC, so this is how a run's
    /// seed reaches the OGM schedule; absent, every seed of a scene shares
    /// one schedule per node, which is what the presets were tuned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_seed: Option<u64>,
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
    /// The most a node's radio waits, once a frame reaches the head of its
    /// queue, before sending it: each transmission draws `U(0, tx_delay_ms)`
    /// (design 50 §3.2). `0..=`[`MAX_TX_DELAY_MS`], default 10, a
    /// de-synchronising value borrowed from BLE's `advDelay`. A radio that
    /// sends at once (LoRa) is 0, which on a dense field makes every
    /// neighbour of a sender forward at the same instant.
    #[serde(default = "Radio::default_tx_delay_ms")]
    pub tx_delay_ms: f64,
    /// Whether the radios listen before talking and resend what is not
    /// acknowledged, and by which radio's rules (design 56). `null`, the
    /// default, does neither. Its random backoff replaces `tx_delay_ms`, which
    /// must be 0 with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csma: Option<CsmaPreset>,
}

impl Radio {
    fn default_noise_sigma_db() -> f64 {
        1.5
    }

    fn default_delivery_steepness() -> f64 {
        0.3
    }

    fn default_tx_delay_ms() -> f64 {
        10.0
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
        if self.schema != SCHEMA_VERSION {
            return fail(format!(
                "schema {} is not supported (this sandbox reads schema {SCHEMA_VERSION})",
                self.schema
            ));
        }
        within("duration_s", self.duration_s, 0.0, MAX_DURATION_S)?;
        if self.duration_s <= 0.0 {
            return fail("duration_s must be positive".into());
        }
        self.radio.validate()?;
        self.router.validate()?;

        if self.nodes.len() > MAX_NODES {
            return fail(format!(
                "{} nodes is too many: the sandbox runs up to {MAX_NODES} nodes",
                self.nodes.len()
            ));
        }
        let mut names = std::collections::BTreeSet::new();
        for node in &self.nodes {
            if node.name.is_empty() {
                return fail("a node has an empty name".into());
            }
            if !names.insert(node.name.as_str()) {
                return fail(format!("duplicate node name {:?}", node.name));
            }
            position(&node.name, node.x, node.y)?;
        }
        let known = |role: &str, name: &str| {
            if names.contains(name) {
                Ok(())
            } else {
                fail(format!("{role} names node {name:?}, which does not exist"))
            }
        };

        if self.jammers.len() > MAX_JAMMERS {
            return fail(format!(
                "{} jammers is too many: the sandbox runs up to {MAX_JAMMERS} jammers",
                self.jammers.len()
            ));
        }
        for jammer in &self.jammers {
            position("a jammer", jammer.x, jammer.y)?;
            within(
                "jammer power_dbm",
                jammer.power_dbm,
                POWER_DBM_RANGE.0,
                POWER_DBM_RANGE.1,
            )?;
            within("jammer on_s", jammer.on_s, 0.0, f64::MAX)?;
            if let Some(off_s) = jammer.off_s {
                within("jammer off_s", off_s, 0.0, f64::MAX)?;
                if off_s <= jammer.on_s {
                    return fail("a jammer's off_s must be after its on_s".into());
                }
            }
        }

        if self.streams.len() > MAX_STREAMS {
            return fail(format!(
                "{} streams is too many: the sandbox runs up to {MAX_STREAMS} streams",
                self.streams.len()
            ));
        }
        for stream in &self.streams {
            known("a stream", &stream.src)?;
            known("a stream", &stream.dst)?;
            within("stream rate_hz", stream.rate_hz, 0.0, MAX_RATE_HZ)?;
            if stream.rate_hz <= 0.0 {
                return fail("a stream's rate_hz must be positive".into());
            }
            within("stream start_s", stream.start_s, 0.0, f64::MAX)?;
        }

        if self.events.len() > MAX_EVENTS {
            return fail(format!(
                "{} events is too many: the sandbox runs up to {MAX_EVENTS} events",
                self.events.len()
            ));
        }
        for event in &self.events {
            within("event at_s", event.at_s, 0.0, f64::MAX)?;
            match (&event.kill, &event.revive) {
                (Some(name), None) | (None, Some(name)) => known("an event", name)?,
                _ => return fail("an event must name exactly one of kill or revive".into()),
            }
        }
        Ok(())
    }
}

impl Radio {
    fn validate(&self) -> Result<(), ScenarioError> {
        within(
            "radio tx_power_dbm",
            self.tx_power_dbm,
            POWER_DBM_RANGE.0,
            POWER_DBM_RANGE.1,
        )?;
        within(
            "radio max_range_m",
            self.max_range_m,
            0.0,
            4.0 * MAX_COORD_M,
        )?;
        within("radio freq_hz", self.freq_hz, 1e3, 1e12)?;
        within("radio bitrate_bps", self.bitrate_bps, MIN_BITRATE_BPS, 1e10)?;
        within("radio capture_db", self.capture_db, 0.0, 60.0)?;
        within("radio noise_sigma_db", self.noise_sigma_db, 0.0, 30.0)?;
        within(
            "radio delivery_steepness",
            self.delivery_steepness,
            0.0,
            10.0,
        )?;
        within("radio tx_delay_ms", self.tx_delay_ms, 0.0, MAX_TX_DELAY_MS)?;
        if self.csma.is_some() && self.tx_delay_ms > 0.0 {
            return fail(
                "radio tx_delay_ms must be 0 with csma, whose random backoff replaces it".into(),
            );
        }
        if self.max_range_m <= 0.0 || self.delivery_steepness <= 0.0 {
            return fail("radio max_range_m and delivery_steepness must be positive".into());
        }
        Ok(())
    }
}

impl RouterSettings {
    fn validate(&self) -> Result<(), ScenarioError> {
        let [i_min, i_max] = self.trickle_ms;
        let (lo, hi) = INTERVAL_MS_RANGE;
        if !(lo <= i_min && i_min <= i_max && i_max <= hi) {
            return fail(format!(
                "router trickle_ms [{i_min}, {i_max}] must satisfy {lo} <= i_min <= i_max <= {hi}"
            ));
        }
        if let Some(k) = self.keepalive_ms
            && !(lo..=hi).contains(&k)
        {
            return fail(format!(
                "router keepalive_ms {k} must be between {lo} and {hi}"
            ));
        }
        Ok(())
    }
}

fn fail<T>(message: String) -> Result<T, ScenarioError> {
    Err(ScenarioError(message))
}

/// `value` must be finite and in `[lo, hi]`.
pub(crate) fn within(field: &str, value: f64, lo: f64, hi: f64) -> Result<(), ScenarioError> {
    if !value.is_finite() {
        return fail(format!("{field} must be a finite number"));
    }
    if !(lo..=hi).contains(&value) {
        return fail(format!("{field} {value} must be between {lo} and {hi}"));
    }
    Ok(())
}

pub(crate) fn position(what: &str, x: f64, y: f64) -> Result<(), ScenarioError> {
    within(&format!("{what}'s x"), x, -MAX_COORD_M, MAX_COORD_M)?;
    within(&format!("{what}'s y"), y, -MAX_COORD_M, MAX_COORD_M)
}
