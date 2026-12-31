//! Per-link participation features ([`LinkFeatures`]).
//!
//! This lives in the `no_std`, allocation-free core (unlike [`config`], which
//! needs `alloc` for its `String`/`Vec` fields) because [`CentralRouter`] stores
//! a `LinkFeatures` per interface and gates traffic on it on every embedded
//! deployment, where `alloc` may be absent.  The serde derives — used only to
//! parse the `features:` config block on the host — are gated behind the
//! `alloc` feature, so the plain flag struct is available everywhere while the
//! (de)serialization machinery is compiled only where the config layer is.
//!
//! [`config`]: crate::config
//! [`CentralRouter`]: crate::CentralRouter

/// One link's keep-alive heartbeat cadence.  Carried on
/// [`LinkFeatures::tx_keepalive`] rather than as a separate `Driver`
/// constructor parameter, so it rides along on the per-link config/features
/// plumbing that already exists instead of adding a parallel one.
// `deny_unknown_fields` turns a misspelled key (e.g. `intervall_ms`) into a
// hard parse error rather than a silent fall-back to the default cadence —
// the same reasoning `LinkFeatures` documents for its own use of this
// attribute.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "alloc", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "alloc", serde(default, deny_unknown_fields))]
pub struct KeepAliveConfig {
    /// The heartbeat period, in milliseconds.
    pub interval_ms: u64,
}

impl KeepAliveConfig {
    /// Default keep-alive cadence (5 s) used when a `tx_keepalive: {}` block
    /// omits `interval_ms`.
    pub const fn default_interval_ms() -> u64 {
        5_000
    }

    /// This cadence as a [`core::time::Duration`].
    pub fn interval(&self) -> core::time::Duration {
        core::time::Duration::from_millis(self.interval_ms)
    }
}

impl Default for KeepAliveConfig {
    fn default() -> Self {
        Self {
            interval_ms: Self::default_interval_ms(),
        }
    }
}

/// Per-link participation capabilities: one **send** gate and one **receive**
/// gate for each of the two planes — the OGM control plane (topology) and the
/// data plane (unicast, multicast, and broadcast lumped together) — plus the
/// keep-alive heartbeat's transmit schedule.  Each flag is an independent
/// switch on how *this node* takes part in the mesh over *this one link*; the
/// two ends of a link may be configured asymmetrically (a LoRa edge node may
/// [`tx_ogm`](Self::tx_ogm) while a ground station fronting that same mesh
/// does not).
///
/// Every **bool** gate defaults to `true` — a link with no `features:` block,
/// or one that names only the flags it flips, is a fully participating link
/// (the historical behavior). [`tx_keepalive`](Self::tx_keepalive) and
/// [`track_data`](Self::track_data) are the exceptions: they default to off,
/// since each is a new, opt-in cost rather than part of the historical
/// baseline. A link
/// that turns some off participates partially. Some illustrative shapes:
///
/// - **ground station fronting a LoRa mesh (reachable)**: only `tx_ogm: false` —
///   hears the edge nodes' OGMs (so they stay visible *and reachable*, since
///   `tx_data` is still on) and bridges data, but stays OGM-silent on the slow
///   link, so it spends no airtime announcing there.
/// - **read-only front / tap**: `tx_ogm: false`, `tx_data: false` — learns the
///   nodes behind the link for local visibility (surfaced via the management
///   API) but advertises them to no one and transmits nothing; a pure observer
///   that never black-holes traffic (see [`tx_data`](Self::tx_data)).
/// - **broadcast-only "terminal" node**: `tx_ogm: false`, `rx_ogm: false` — data
///   flows both ways but no topology is announced or learned; the link is never
///   a transit path.
// `serde(default)` fills every omitted field from the `Default` impl below
// (the single source of the all-true default), so a partial `features:` block
// flips only the flags it names.  `deny_unknown_fields` turns a misspelled gate
// key into a hard parse error rather than a silent no-op — important because
// every flag defaults to *participate*, so a typo would otherwise fail open
// (e.g. `tx_ogmm: false` would leave the node flooding OGMs onto the very link
// it was meant to silence).  `LinkConfig` can't do the same (its `#[serde(
// flatten)]` transport is incompatible with `deny_unknown_fields`), but this
// leaf struct can.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "alloc", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "alloc", serde(default, deny_unknown_fields))]
pub struct LinkFeatures {
    /// Send OGMs on this link: emit this node's own Trickle-paced OGMs *and*
    /// re-flood others' OGMs out this link, announcing topology on it.  `false`
    /// keeps the node OGM-silent here (no own emission, no re-floods) — the
    /// dominant airtime saving on a slow link a ground station only fronts.
    pub tx_ogm: bool,
    /// Receive OGMs on this link: accept inbound OGMs *and learn routes from
    /// them*, so the link may become a next hop.  `false` drops an OGM heard
    /// here before the engine sees it — nothing behind this link is ever
    /// learned, so the node cannot be routed *through* it.
    pub rx_ogm: bool,
    /// Send data-plane traffic (unicast, multicast, *and* broadcast) onto this
    /// link.  `false` transmits no data at all — a listen-only link.  Because
    /// `tx_data` *is* this node's ability to deliver to whatever is behind the
    /// link, it also governs routing.  A neighbor this node reaches only over
    /// `tx_data`-off links ranks below every other next hop, and of several
    /// links to one neighbor, data takes one that sends it.  An originator
    /// with no better next hop (learned via [`rx_ogm`](Self::rx_ogm)) is kept
    /// in the local table for visibility but its OGM is *not* re-flooded, so
    /// this node never advertises a route it cannot honor.  That is what makes a
    /// `tx_data`-off, `rx_ogm`-on "read-only front" observe the nodes behind the
    /// link (surfaced via the management API) without black-holing peers that
    /// would otherwise route to them through it.
    pub tx_data: bool,
    /// Receive data-plane traffic (unicast, multicast, *and* broadcast) on this
    /// link: accept it to deliver locally, forward onward, or bridge onto other
    /// links.  `false` drops inbound data before the engine sees it, and so also
    /// withholds re-floods and `OgmEcho`es here.  A re-flood would offer a
    /// route through this node that it then drops; either one would show a
    /// neighbour that this node hears it, which on an open mesh is what lets
    /// that neighbour route to this node over the link (design 30's link
    /// symmetry).  So neighbours there reach this node another way, or not at
    /// all, and count it among their unverified neighbours.  This node's own
    /// OGM still goes out (with [`tx_ogm`](Self::tx_ogm)), so it still sends
    /// to them over the link.  An authenticated mesh does not read echoes, so
    /// this node also answers no next-hop challenge on the link: a neighbour
    /// there never proves it over this link, and so reaches it another way or
    /// not at all, rather than sending it data here that is dropped.
    pub rx_data: bool,
    /// Send keep-alive heartbeats on this link at the given cadence. `None`
    /// (the default) disables keep-alive transmission entirely — the
    /// graceful-degradation default, since a neighbor never heard sending one
    /// is never penalized for its silence (see
    /// `BatmanEngine::keepalive_missed`). Reception of keep-alives is always
    /// accepted regardless of this setting — it costs nothing to observe one
    /// opportunistically, so there is no matching `rx_keepalive` gate.
    pub tx_keepalive: Option<KeepAliveConfig>,
    /// Track the unicast data this node *originates* onto this link end to end:
    /// number it, and learn from its destination whether it arrived (design
    /// 46). Off by default. It costs every such frame 22 bytes on an
    /// authenticated mesh and 14 on an open one, all the way to its
    /// destination, and a report back for every 16 frames or fewer.
    ///
    /// On an authenticated mesh the node also routes by it: a next hop through
    /// which most of the data to a destination is lost gives way to any other in
    /// good order (design 71).
    ///
    /// It needs a boot epoch
    /// ([`CentralRouter::set_boot_epoch`](crate::CentralRouter::set_boot_epoch))
    /// and does nothing without one. Every node on the way must know the packet
    /// types, so turn it on only once the whole mesh runs a build that does. A
    /// node relays, counts and reports on tracked data whatever this says.
    pub track_data: bool,
    /// The lowest class of user data sent on this link (design 72 §3.2):
    /// `bulk` sends everything, `normal` everything but bulk, `urgent` only
    /// urgent data. Routing frames, ARP, IPv6 neighbour discovery and
    /// certificate requests and replies are sent whatever it says, and
    /// [`tx_data`](Self::tx_data) off still stops all data. `None` (the
    /// default) is `normal` on a [`Slow`](crate::link::LinkSpeed::Slow) link
    /// and `bulk` elsewhere; see
    /// [`CentralRouter::tx_priority_min`](crate::CentralRouter::tx_priority_min).
    ///
    /// It does not steer: a frame refused here is dropped, not sent another way.
    pub tx_priority_min: Option<crate::class::TrafficClass>,
}

impl Default for LinkFeatures {
    fn default() -> Self {
        Self {
            tx_ogm: true,
            rx_ogm: true,
            tx_data: true,
            rx_data: true,
            tx_keepalive: None,
            track_data: false,
            tx_priority_min: None,
        }
    }
}
