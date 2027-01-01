//! Central router orchestration for the wayfinder mesh.
//!
//! [`CentralRouter`] wraps the [`batman`] routing engine with an ident table, a
//! per-(neighbor, interface) link-quality table, opt-in OGM authentication
//! ([`auth`]), and the observability counters and estimators surfaced through
//! the management API. It is the single object driven by both an embedded node
//! and the host driver: it demuxes received frames by protocol, paces periodic
//! OGM emission, and plans unicast, multicast, and broadcast egress. The mesh
//! interface it speaks to is the [`link::LinkT`] trait. The crate is `no_std`
//! (host-only helpers are gated behind the `std`/`alloc` features).
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

#[cfg(feature = "alloc")]
extern crate alloc;

pub use batman;
pub use interfaces;
pub use wayfinder_auth;

use batman::BatmanEngine;
use batman::MAX_MCAST_DESTS;
use batman::wire::BatmanBroadcastPacket;
use batman::wire::BatmanCertReplyPacket;
use batman::wire::BatmanCertReqPacket;
use batman::wire::BatmanEchoPacket;
use batman::wire::BatmanNextHopChallengePacket;
use batman::wire::BatmanNextHopResponsePacket;
use batman::wire::BatmanPacketType;
use batman::wire::BatmanRenewReplyPacket;
use batman::wire::BatmanRenewReqPacket;
use batman::wire::BatmanUnicastPacket;
use batman::wire::BatmanUnicastTrackedOpenPacket;
use batman::wire::BatmanUnicastTrackedPacket;
use batman::wire::ETH_P_BATMAN;
use batman::wire::McastAuthForm;
use batman::wire::McastPacketView;
use batman::wire::write_mcast;
use class::Classified;
use core::time::Duration;
use interfaces::engine::FrameSink;
use interfaces::engine::MeshRoutingEngine;
use interfaces::engine::RoutingAction;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameData;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use interfaces::link::LinkMetrics;
use interfaces::time::Millis;
use tracing::debug;
use tracing::error;
use tracing::info;
use tracing::trace;
use tracing::warn;
use wayfinder_alarm::Severity;
use wayfinder_auth::MembershipCert;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Log a field-free drop, with `reason` as a field.
///
/// One cold callsite for the whole module instead of one `trace!` per drop
/// site (design 37 §5.2 and §5.3, accepted under §8.1). Every `trace!`
/// callsite compiles its own record-building code into a board image, a few
/// hundred bytes of flash each, whether or not the record is ever enabled;
/// this costs one. It stays in the `wayfinder` target, so a `wayfinder=trace`
/// filter still selects it. What is given up is a distinct message and line
/// number per site, which the `reason` replaces.
///
/// Only for drops whose record carries no other field: a site that logs
/// fields of its own keeps its own `trace!`.
#[cold]
#[inline(never)]
fn trace_drop(reason: &'static str) {
    trace!(reason, "drop");
}

use crate::auth::OgmAuth;
use crate::delivery::ReceiverLedger;
use crate::delivery::SourceLedger;
use crate::link_quality::EgressLink;
use crate::link_quality::LinkQualityTable;
use crate::link_quality::normalize_quality;
use crate::routing_table::IdentTable;
use batman::wire::BATMAN_VERSION;

pub use crate::link_quality::LinkQualityRecord;
pub use crate::tracked::DeliveryCounters;

crate::define_profile! {
    /// The default capacities a `CentralRouter` is built with when no profile is
    /// named. Small enough to build on an ordinary thread's stack, which tests,
    /// the simulator and the tick driver do; a gateway binary names [`host`]
    /// instead (design 26). Downstream crates whose own defaults
    /// must match the router's name this rather than repeating the literals;
    /// `router_defaults_preserve_todays_capacities` pins the two together.
    pub default {
        originators: 128,
        interfaces: 8,
        mcast_members: 64,
        local_mcast: 16,
        ident_table: 128,
        ident_live: 100,
        link_quality: 64,
        neighbor_keys: 64,
        revoked: 32,
        in_flight_cert_requests: 16,
        pending_replies: 16,
        max_frame_len: 2048,
    }
}

crate::define_profile! {
    /// Capacities for a node with a server's memory: the certificate authority,
    /// a VPN hub, any `wayfinder-tap` in a data centre (design 26). Sized so no
    /// mesh we run gets near them — on a VPN hub every peer is a direct
    /// neighbour, which is what fills `default`'s 64 neighbour keys first.
    ///
    /// A router at these sizes is about 1.8 MB, so it cannot be built on a
    /// default thread's stack: `wayfinder-driver` builds it on a short-lived
    /// thread with room for it and keeps only the `Arc` it is moved into.
    /// `the_host_profile_pins_design_26s_capacities` pins every number.
    pub host {
        originators: 4096,
        interfaces: 8,
        mcast_members: 1024,
        local_mcast: 64,
        ident_table: 4096,
        ident_live: 3500,
        link_quality: 1024,
        neighbor_keys: 1024,
        revoked: 1024,
        in_flight_cert_requests: 256,
        pending_replies: 256,
        max_frame_len: 2048,
        tracked_dests: 16,
        reporting_sources: 32,
    }
}

/// Re-exported so a profile can be declared as `wayfinder::define_profile!`
/// alongside the [`router_for!`] that consumes it.
pub use interfaces::define_profile;

/// Build the concrete [`CentralRouter`] type for a capacity profile declared
/// with [`define_profile!`].
///
/// `CentralRouter` takes thirteen const arguments. Writing them positionally is
/// how a router silently ends up with a 16-entry link-quality table and a
/// 64-entry originator table when the two were meant the other way round, so
/// the order lives here — in the crate that defines it — and never at a call
/// site:
///
/// ```
/// wayfinder::define_profile! {
///     pub embedded {
///         originators: 16,
///         interfaces: 2,
///         mcast_members: 8,
///         local_mcast: 4,
///         ident_table: 16,
///         ident_live: 12,
///         link_quality: 16,
///         neighbor_keys: 8,
///         revoked: 4,
///         in_flight_cert_requests: 2,
///         pending_replies: 2,
///         max_frame_len: 256,
///     }
/// }
/// type EmbeddedRouter = wayfinder::router_for!(embedded);
/// ```
///
/// The profile is named by an ident path (`embedded`, `crate::profiles::tiny`);
/// a `$p:path` capture would be an opaque fragment that `::CONST` cannot be
/// appended to.
#[macro_export]
macro_rules! router_for {
    ($($p:ident)::+) => {
        $crate::CentralRouter<
            { $($p)::+::ORIGINATORS },
            { $($p)::+::INTERFACES },
            { $($p)::+::MCAST_MEMBERS },
            { $($p)::+::LOCAL_MCAST },
            { $($p)::+::IDENT_TABLE },
            { $($p)::+::IDENT_LIVE },
            { $($p)::+::LINK_QUALITY },
            { $($p)::+::NEIGHBOR_KEYS },
            { $($p)::+::REVOKED },
            { $($p)::+::IN_FLIGHT_CERT_REQUESTS },
            { $($p)::+::PENDING_REPLIES },
            { $($p)::+::TRACKED_DESTS },
            { $($p)::+::REPORTING_SOURCES },
        >
    };
}

/// Per-link Trickle configuration ([`config::LinkConfig`]) so links with
/// different speeds back off OGM emission on independent schedules.
#[cfg(feature = "alloc")]
pub mod config;

pub mod auth;
/// A frame's traffic class (design 72 §3.1), read from its application's mark.
pub mod class;
pub mod delivery;
/// Per-link participation features ([`features::LinkFeatures`]), in the
/// allocation-free core so the router can gate traffic on every deployment.
pub mod features;
pub mod link;
pub mod load;

#[cfg(test)]
mod capacity_tests;
mod link_quality;
pub mod reflood;
#[cfg(test)]
mod reflood_tests;
mod routing_table;
mod tracked;

/// Capacity-erased access to a [`CentralRouter`], so a driver generic over a
/// router names one type parameter instead of thirteen const arguments.
pub mod ping;
pub mod router_ops;

/// EtherType demuxed to the BATMAN engine by
/// [`handle_frame_with_metrics`](CentralRouter::handle_frame_with_metrics).
pub const DEFAULT_BATMAN_ETHER_TYPE: u16 = 0x4305;

/// Ingress demuxes on [`DEFAULT_BATMAN_ETHER_TYPE`] while the control-plane
/// frames `auth/` builds are stamped with [`ETH_P_BATMAN`]. The two have always
/// been the same number; this makes them the same *fact*.
///
/// Worth an assertion rather than a comment because of how the mismatch would
/// present: `DEFAULT_BATMAN_ETHER_TYPE` is `pub` and reads like a knob, and a
/// node that shipped with the two diverged would emit every cert request,
/// cert reply, challenge, response and renewal under an EtherType its peers
/// drop *before* any path that traces. Silent on both ends.
const _: () = assert!(DEFAULT_BATMAN_ETHER_TYPE == ETH_P_BATMAN);

/// Maximum number of interested listeners for which a multicast frame is sent
/// as individual unicasts before falling back to flooding, matching the spirit
/// of batman-adv's multicast fanout limit.  Beyond this count, flooding is
/// cheaper than many point-to-point copies.
pub const MCAST_FANOUT: usize = 16;

/// The engine refuses a destination list longer than `batman::MAX_MCAST_DESTS`,
/// and this is the cap the *sender* applies — so they must agree, or a
/// forwarder would refuse a legitimate maximum-size frame whole and multicast
/// would fail mesh-wide with nothing pointing at the mismatch. `batman` cannot
/// depend on `wayfinder`, so the check lives here, where both are visible.
const _: () = assert!(MCAST_FANOUT == batman::MAX_MCAST_DESTS);

/// Error returned by [`CentralRouter::handle_local`] and
/// [`CentralRouter::handle_local_mcast`] when the frame cannot be sent onto the
/// mesh.  No bytes are written to the caller's `tx_buf` when either variant is
/// returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSendError {
    /// The packet header plus the caller's payload do not fit in the supplied
    /// transmit buffer. The caller should retry with a larger `tx_buf` (or
    /// drop the frame).
    BufferTooSmall,
    /// The router is [`auth_locked`](CentralRouter::auth_locked): `require_auth`
    /// is set and no valid membership cert is installed yet, so the router
    /// must not originate any mesh traffic. The frame is dropped; install a
    /// valid cert via [`set_auth`](CentralRouter::set_auth) to unlock.
    AuthLocked,
    /// A route to the destination is known, but no candidate next hop for it
    /// has proven itself yet (or its proof has lapsed).
    ///
    /// Distinct from "no route known" (which still falls back to addressing
    /// `dest` directly, on the assumption it may be a direct, non-mesh peer):
    /// here a path genuinely exists, so silently falling back the same way
    /// would address the frame to a destination that is not actually one hop
    /// away, over whatever egress the link-quality table picks — writable by
    /// a spoofed source before any authentication verdict. That is exactly
    /// the interception the next-hop proof gate exists to close. See
    /// `docs/design/implemented/09-mesh-auth-gaps.md` §4.
    RouteUnproven,
    /// The frame would leave on a link that sends no data
    /// ([`tx_data`](features::LinkFeatures::tx_data) off).
    ///
    /// Only from a node with a boot epoch, which settles the interface itself
    /// ([`LocalFrame::egress`]). On any other node the driver refuses the frame
    /// when it dispatches it.
    TxGated,
}

/// A frame [`CentralRouter::handle_local`] built from host data, ready to hand
/// to a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalFrame<'a> {
    /// The neighbour to address it to, or [`Mac::BROADCAST`] for a flood.
    pub dst: Mac,
    /// Its EtherType.
    pub protocol: u16,
    /// The BATMAN header and the host data, in the caller's buffer.
    pub payload: &'a [u8],
    /// The one interface it must leave on, or `None` to let
    /// [`CentralRouter::get_egress_interface`] choose. That link's transmit gate
    /// has already been consulted.
    ///
    /// Named when the node has a boot epoch, because the interface then decided
    /// whether the frame is tracked (design 46 §3.1).
    pub egress: Option<usize>,
}

/// Maximum number of mesh interfaces for which the router keeps independent
/// throughput estimates.  Interfaces are addressed by their registration index
/// (the same `iface_idx` used by the link-quality and OGM-schedule tables);
/// frames on an index at or beyond this bound are still routed correctly but
/// are not measured.  Sized generously for the small radio meshes this targets.
///
/// Defined as [`batman::MAX_INTERFACES`] rather than a separate literal so the
/// throughput-tracking bound cannot silently drift away from the bound the
/// BATMAN engine uses to pace OGM emission: an interface index the engine
/// schedules an OGM for must be one this router also measures, and vice versa.
pub const MAX_INTERFACES: usize = batman::MAX_INTERFACES;

/// Maximum length, in bytes, of a mesh interface's human-readable name.
///
/// Names are display metadata only — nothing routes on them, and they never
/// reach the wire — but they are stored inside the heap-free router so an
/// embedded node can serve them over the management API just like a host can.
/// The bound is what keeps that storage a fixed `MAX_INTERFACE_NAME_LEN ×
/// INTERFACES` cost rather than an unbounded one; 16 bytes comfortably holds
/// the `wlan0`/`lora-roof` style labels an operator writes, for 192 bytes of
/// router at the default capacities (24 bytes stored per interface, including
/// the length, across [`MAX_INTERFACES`]).
pub const MAX_INTERFACE_NAME_LEN: usize = 16;

/// A mesh interface's human-readable name, stored heap-free at a fixed
/// [`MAX_INTERFACE_NAME_LEN`] capacity. Empty means "unnamed": a consumer then
/// falls back to displaying the interface's index.
pub type InterfaceName = heapless::String<MAX_INTERFACE_NAME_LEN>;

/// Floor a configured keep-alive interval is clamped to
/// ([`CentralRouter::configure_interface_keepalive`]) rather than left
/// arbitrarily close to zero. Chosen well below any realistic operator-chosen
/// cadence (the default is 5s) so it only bites a degenerate/typo'd config
/// value, not a legitimately fast one.
pub const MIN_KEEPALIVE_INTERVAL: core::time::Duration = core::time::Duration::from_millis(100);

/// Capacity of the BATMAN originator (routing) table.  Must be a power of two
/// (a `heapless` map requirement) and is also the bound on the broadcast-dedup
/// table; 128 leaves headroom over a typical mesh.  Exposed so the management
/// API can report how close the table is to saturation.
pub const ORIGINATOR_CAPACITY: usize = 128;

/// Time constant of the throughput EWMA, in microseconds.  An idle interface's
/// estimated rate decays to ~37% of its prior value over this window, so it is
/// the rough "memory" of the smoothed rate: long enough to ride out the gaps
/// between bursty mesh frames, short enough to track real changes within a few
/// seconds.
const RATE_TAU_US: u64 = 5_000_000;

/// Fractional bits of [`RateEstimator`]'s fixed-point *byte* rate.  Eight
/// bits leave the fold's `rate · τ` product room for ~14 GB/s before it
/// saturates a `u64` — far beyond any link here.
///
/// Precision: the round-to-nearest fold stops moving once its step drops below
/// half an LSB, so the estimate can stall up to `(τ+dt)/(2·dt)` LSBs short of
/// the true rate (low while rising, high while falling), on top of the 1/256
/// B/s quantization.  At 10 B per 100 µs that is ~98 B/s of 100 kB/s (0.1%);
/// a bucket holds many bytes, so the byte rate stays well inside 1%.
const RATE_BPS_FRAC_BITS: u32 = 8;

/// Fractional bits of [`RateEstimator`]'s fixed-point *frame* rate.  A frame
/// bucket holds one or a few frames, so at [`RATE_BPS_FRAC_BITS`]'s Q8 the
/// stall above is ~1% of the rate and the quantization is 6% at one frame per
/// 30 s — the cadence of a LoRa board's OGMs and of the cert and
/// untaggable-drop counters.  Q20 cuts both by 4096× (~0.02 fps at 10 kfps,
/// <10⁻⁶ fps of quantization) and still leaves `rate · τ` room for ~3.5 M
/// frames/s before saturating.
const RATE_FPS_FRAC_BITS: u32 = 20;

/// A time-decayed (EWMA) estimate of one interface/direction's throughput,
/// rather than a cumulative counter: a node that runs for weeks reports a
/// bounded, here-and-now rate with no ever-growing total to age out.
///
/// Updates are event-driven — one [`observe`](RateEstimator::observe) per frame,
/// stamped with the loop's monotonic `now` — and the smoothed value also decays
/// toward zero as that `now` advances without traffic, so [`rate`](
/// RateEstimator::rate) reads a *current* estimate even while idle.  All state
/// lives in the `no_std` routing core so an embedded node that drives the
/// [`CentralRouter`] directly produces the same statistics with no host-side
/// tally to keep.
///
/// **Integer on the packet path.**  Blending a bucket of `b` units held over
/// `dt` into a rate `r` with the time-aware weight `α = dt / (τ + dt)` is
/// `r·(1−α) + (b/dt)·α`, which simplifies to `(r·τ + b) / (τ + dt)`: no divide
/// by `dt`, so the fold is one multiply, one add and one divide in integers.
/// [`observe`](Self::observe) runs once per frame, and on a board without a
/// double-precision FPU (all of them; the STM32WL55 has no FPU at all) an `f64`
/// fold costs ~3 KiB of soft-float builtins and a dozen library calls per
/// frame.  Only [`rate`](Self::rate), on the management read path, uses `f64`.
#[derive(Debug, Clone, Copy, Default)]
struct RateEstimator {
    /// Smoothed rate in bytes/sec, as of `last`, fixed point with
    /// [`RATE_BPS_FRAC_BITS`] fractional bits.
    bps: u64,
    /// Smoothed rate in frames/sec, as of `last`, fixed point with
    /// [`RATE_FPS_FRAC_BITS`] fractional bits.
    fps: u64,
    /// Bytes observed at the `last` instant but not yet folded into the EWMA
    /// (multiple frames can share one loop `now`); folded once time advances.
    pending_bytes: u64,
    /// Frames observed at the `last` instant, awaiting the same fold.
    pending_frames: u64,
    /// Instant of the current pending bucket, or `None` before the first frame.
    last: Option<Duration>,
}

/// `d` in whole microseconds, saturating (a `u64` of microseconds is ~585,000
/// years, so the saturation is unreachable from a real clock).
fn duration_us(d: Duration) -> u64 {
    d.as_secs()
        .saturating_mul(1_000_000)
        .saturating_add(u64::from(d.subsec_micros()))
}

/// One integer EWMA fold: `(rate·τ + pending·10⁶·2^frac) / (τ + dt)`, rounded
/// to nearest, with `rate` and the result in `frac`-bit fixed point and `dt_us`
/// positive.  Saturates rather than overflowing on absurd inputs.
fn rate_fold(rate: u64, pending: u64, dt_us: u64, frac: u32) -> u64 {
    let num = rate
        .saturating_mul(RATE_TAU_US)
        .saturating_add(pending.saturating_mul(1_000_000u64 << frac));
    let den = RATE_TAU_US.saturating_add(dt_us);
    num.saturating_add(den / 2) / den
}

/// A `frac`-bit fixed-point rate as an `f64`.
fn rate_to_f64(rate: u64, frac: u32) -> f64 {
    rate as f64 / (1u64 << frac) as f64
}

impl RateEstimator {
    /// Fold `bytes` of one frame observed at `now` into the estimate.
    ///
    /// Frames sharing a single `now` (e.g. a flood fanned out in one loop pass)
    /// accumulate into a pending bucket; the bucket is converted to an
    /// instantaneous rate and blended in only once `now` advances, so a
    /// zero-length interval never divides by zero.
    fn observe(&mut self, now: Duration, bytes: usize) {
        match self.last {
            None => {
                self.last = Some(now);
                self.pending_bytes = bytes as u64;
                self.pending_frames = 1;
            }
            // Same (or, defensively, earlier) instant: keep accumulating.
            Some(prev) if now <= prev => {
                self.pending_bytes = self.pending_bytes.saturating_add(bytes as u64);
                self.pending_frames = self.pending_frames.saturating_add(1);
            }
            Some(prev) => {
                let dt_us = duration_us(now - prev);
                // A sub-microsecond advance stays in the same bucket.
                if dt_us == 0 {
                    self.pending_bytes = self.pending_bytes.saturating_add(bytes as u64);
                    self.pending_frames = self.pending_frames.saturating_add(1);
                    return;
                }
                self.bps = rate_fold(self.bps, self.pending_bytes, dt_us, RATE_BPS_FRAC_BITS);
                self.fps = rate_fold(self.fps, self.pending_frames, dt_us, RATE_FPS_FRAC_BITS);
                self.last = Some(now);
                self.pending_bytes = bytes as u64;
                self.pending_frames = 1;
            }
        }
    }

    /// The smoothed `(bytes/sec, frames/sec)` as of `now`, without mutating the
    /// estimator: the pending bucket is folded over the elapsed interval so an
    /// interface that has gone quiet reads as a decaying — eventually
    /// near-zero — rate rather than a stale one.
    fn rate(&self, now: Duration) -> (f64, f64) {
        match self.last {
            None => (0.0, 0.0),
            Some(prev) => {
                let dt_us = duration_us(now.saturating_sub(prev));
                if dt_us == 0 {
                    return (
                        rate_to_f64(self.bps, RATE_BPS_FRAC_BITS),
                        rate_to_f64(self.fps, RATE_FPS_FRAC_BITS),
                    );
                }
                (
                    rate_to_f64(
                        rate_fold(self.bps, self.pending_bytes, dt_us, RATE_BPS_FRAC_BITS),
                        RATE_BPS_FRAC_BITS,
                    ),
                    rate_to_f64(
                        rate_fold(self.fps, self.pending_frames, dt_us, RATE_FPS_FRAC_BITS),
                        RATE_FPS_FRAC_BITS,
                    ),
                )
            }
        }
    }
}

/// A snapshot of one interface's smoothed throughput, evaluated at a caller-
/// supplied instant.  Rates rather than totals: bounded for an arbitrarily
/// long-lived node and directly displayable.  Produced by
/// [`CentralRouter::interface_throughput`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct InterfaceThroughput {
    /// Smoothed receive rate in bytes per second.
    pub rx_bps: f64,
    /// Smoothed receive rate in frames per second.
    pub rx_fps: f64,
    /// Smoothed transmit rate in bytes per second.
    pub tx_bps: f64,
    /// Smoothed transmit rate in frames per second.
    pub tx_fps: f64,
}

/// The `i_max` of an interface's OGM schedule in milliseconds, or the default
/// one's where none is configured.
fn i_max_ms(timer: Option<&batman::TrickleTimer>) -> u32 {
    timer
        .map_or(batman::DEFAULT_OGM_INTERVAL, |t| t.i_max())
        .as_millis()
        .try_into()
        .unwrap_or(u32::MAX)
}

/// Wire length of a link frame carrying a `payload_len`-byte payload: the
/// Ethernet-shaped header `[dst: Mac][src: Mac][protocol: u16]` plus the
/// payload.  The receive path measures throughput in these whole-frame bytes so
/// it matches what the transmit side (which counts the bytes the link adapter
/// puts on the wire) reports.
fn link_frame_wire_len(payload_len: usize) -> usize {
    2 * core::mem::size_of::<Mac>() + core::mem::size_of::<u16>() + payload_len
}

/// An `OgmEcho` is a bare header.
const OGM_ECHO_LEN: usize = core::mem::size_of::<batman::wire::BatmanOgmEchoPacket>();

/// The exact wire length of an OGM (or the echo standing in for its re-flood)
/// staged in `reply`, or `None` when the reply is neither (or states a length its buffer cannot hold).
///
/// The engine writes a re-flood into a scratchpad far larger than the frame,
/// so something has to say where the frame ends. For most forwards the
/// incoming frame's length is the right answer — the reply is that same packet
/// with its TTL decremented. A forwarded *OGM* is the exception: the relay
/// rewrites its TVLV region (see `TvlvType::RouteVia`), so the outgoing
/// frame is a different size from the one that prompted it, in either
/// direction. Its header already carries the answer, so take it from there
/// rather than inferring it.
fn reply_ogm_wire_len(reply: &LinkFrameDataMut<'_>) -> Option<usize> {
    if reply.payload.first() == Some(&BatmanPacketType::OgmEcho.as_u8()) {
        return (OGM_ECHO_LEN <= reply.payload.len()).then_some(OGM_ECHO_LEN);
    }
    let (ogm, _) = batman::wire::BatmanOgmPacket::ref_from_prefix(reply.payload).ok()?;
    if ogm.packet_type != BatmanPacketType::Ogm.as_u8() {
        return None;
    }
    let total = core::mem::size_of::<batman::wire::BatmanOgmPacket>()
        .checked_add(u16::from_be(ogm.tvlv_len) as usize)?;
    (total <= reply.payload.len()).then_some(total)
}

/// How the router intends to deliver a multicast frame for a given group,
/// returned by [`CentralRouter::mcast_plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McastPlan {
    /// Send an individual [`BatmanPacketType::Mcast`] packet to each interested
    /// originator — the set returned by [`CentralRouter::mcast_targets`].
    /// Chosen when at least one and at most [`MCAST_FANOUT`] listeners are
    /// known.
    Unicast,
    /// Flood the frame as a broadcast across the whole mesh.  Chosen when no
    /// listeners are known (membership may simply be unlearned) or when more
    /// than [`MCAST_FANOUT`] listeners make flooding cheaper than unicasting.
    Flood,
}

/// One neighbor's keep-alive liveness as of a caller-supplied instant,
/// returned by [`CentralRouter::keepalive_table`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveEntry {
    /// The neighbor this entry describes.
    pub neighbor: Mac,
    /// Milliseconds elapsed since this neighbor's last heard heartbeat, as of
    /// the instant the table was read.
    pub ms_since_last_heard: u64,
    /// The learned heartbeat cadence, in milliseconds — zero until a second
    /// heartbeat has provided a real gap to measure (see
    /// `batman::KeepAliveStats::interval_estimate_ms`).
    pub interval_estimate_ms: u64,
    /// Whether this neighbor has missed its keep-alive budget
    /// ([`BatmanEngine::keepalive_missed`](batman::BatmanEngine::keepalive_missed))
    /// — the signal [`next_hop`](batman::BatmanEngine::next_hop) deprioritizes
    /// a path relayed through this neighbor on, surfaced here so a degraded-
    /// but-not-yet-OGM-stale link is directly observable rather than only
    /// inferable from a route switching away.
    pub missed: bool,
}

/// The egress decision returned by [`CentralRouter::get_egress_interface`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressInterface {
    /// Send out every interface — used for broadcast destinations and for
    /// any destination the router has not yet observed.
    All,
    /// Send out a specific physical interface by its index.
    Interface(usize),
}

/// The two independent outputs produced by processing one received frame.
///
/// The split lifetimes are deliberate and are what let the router avoid
/// copying on the no-alloc path: a forwarded/re-flooded frame is built in the
/// caller's transmit scratchpad (`'tx`), while a locally-delivered frame is
/// borrowed straight out of the received frame (`'rx`).  Both, either, or
/// neither may be present for a given frame.
#[derive(Debug)]
pub struct RxOutcome<'rx, 'tx> {
    /// A frame to (re)transmit onto the mesh — a forwarded unicast, a
    /// re-flooded broadcast, or an OGM reply.  Dispatch it via
    /// [`CentralRouter::get_egress_interface`].  Borrows the transmit buffer.
    pub forward: Option<LinkFrameData<'tx>>,
    /// The inner payload to hand up to the local host (write it to the TAP),
    /// present when a packet reached its final local destination.  Borrows
    /// the received frame.
    pub deliver_local: Option<&'rx [u8]>,
    /// Force `forward`'s egress to this exact interface, bypassing
    /// [`CentralRouter::get_egress_interface`] entirely.
    ///
    /// `None` for every ordinary forward (re-flood, cert reply, OGM reply):
    /// those dispatch via the normal metric-driven/broadcast egress choice.
    /// Set only for a next-hop proof *response* — link-local and single-hop
    /// by construction (see `BatmanNextHopResponsePacket`), so it must go
    /// straight back out the interface its challenge arrived on. Resolving it
    /// through routing state instead would fall back to the link-quality
    /// table whenever this node has not yet independently proven the
    /// challenger itself, and that table is writable by a spoofed source on a
    /// *different* interface before any authentication verdict — exactly the
    /// misdirection this proof exists to rule out. See
    /// `docs/design/implemented/09-mesh-auth-gaps.md` §4.
    pub pin_egress_iface: Option<usize>,
}

impl RxOutcome<'_, '_> {
    /// An outcome that neither forwards nor delivers anything — the result of
    /// a consumed control packet or a dropped frame.
    fn empty() -> Self {
        Self {
            forward: None,
            deliver_local: None,
            pin_egress_iface: None,
        }
    }
}

/// How often a node evaluates whether its membership certificate needs
/// renewing over the mesh.
///
/// Fifteen minutes, matching the host renewer's `RENEWAL_CHECK_INTERVAL` and
/// for the same reason: the question is answered from state already in memory,
/// but it is asked from a path that also runs per frame, so it is paced rather
/// than evaluated continuously. It is also this node's retry cadence when a
/// renewal goes unanswered, which is what sets the floor.
///
/// **No backoff**, deliberately (design 24 §9.4). At the seven-day lifetime
/// `wayfinder-ca` issues, the renewal window is about 42 hours, so a fixed
/// quarter-hour cadence gives a partitioned board roughly 170 attempts to find
/// a path back — and each attempt is one small frame against a window measured
/// in days. Backoff would trade that margin for an airtime saving nothing has
/// asked for, on a node that spends more on a single OGM round.
pub const RENEWAL_POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// The central mesh router: it wraps the [`BatmanEngine`] with an ident table,
/// a per-(neighbor, interface) link-quality table, opt-in OGM authentication,
/// and the observability counters/estimators. It demuxes received frames by
/// protocol, drives periodic OGM emission, and plans unicast/multicast/broadcast
/// egress — the single object both the embedded node and the host driver own.
pub struct CentralRouter<
    const ORIGINATORS: usize = ORIGINATOR_CAPACITY,
    const INTERFACES: usize = MAX_INTERFACES,
    const MCAST_MEMBERS: usize = { batman::MAX_MCAST_MEMBERS },
    const LOCAL_MCAST: usize = { batman::MAX_LOCAL_MCAST },
    const IDENT_TABLE: usize = { crate::routing_table::IDENT_TABLE_CAP },
    const IDENT_LIVE: usize = { crate::routing_table::IDENT_TABLE_MAX },
    const LINK_QUALITY: usize = { crate::link_quality::LINK_QUALITY_CAPACITY },
    const NEIGHBOR_KEYS: usize = { crate::auth::MAX_NEIGHBOR_KEYS },
    const REVOKED: usize = { crate::auth::MAX_REVOKED },
    const IN_FLIGHT_CERT_REQUESTS: usize = { crate::auth::MAX_IN_FLIGHT_CERT_REQUESTS },
    const PENDING_REPLIES: usize = { crate::auth::MAX_PENDING_REPLIES },
    const TRACKED_DESTS: usize = { default::TRACKED_DESTS },
    const REPORTING_SOURCES: usize = { default::REPORTING_SOURCES },
> {
    /// The Batman routing engine for this router.  Its originator capacity is
    /// [`ORIGINATOR_CAPACITY`] — a power of two, as the `heapless` map requires.
    batman: BatmanEngine<ORIGINATORS, INTERFACES, MCAST_MEMBERS, LOCAL_MCAST>,
    ident_table: IdentTable<Mac, IDENT_TABLE, IDENT_LIVE>,
    link_quality: LinkQualityTable<Mac, LINK_QUALITY>,
    /// Per-interface receive-rate estimators, indexed by interface registration
    /// order (`iface_idx`).  See [`RateEstimator`].
    rx_rates: [RateEstimator; INTERFACES],
    /// Per-interface transmit-rate estimators, indexed by interface
    /// registration order (`iface_idx`).
    tx_rates: [RateEstimator; INTERFACES],
    /// What each interface failed to send, indexed like `tx_rates`.
    tx_drops: [crate::load::TxDrops; INTERFACES],
    /// Per interface, the frames held below its lowest class (design 72 §3.6).
    class_drops: [crate::load::ClassDrops; INTERFACES],
    /// Frames a full outgoing buffer refused — see
    /// [`staging_drops`](CentralRouter::staging_drops).
    staging_drops: u32,
    /// The share of recent passes in which that buffer refused a frame.
    staging_share: crate::load::LossShare,
    /// Number of interfaces actually in use — the count of distinct indices the
    /// router has seen configured or carrying traffic, capped at
    /// `INTERFACES`.  Bounds the slice [`interface_throughput`] reports so
    /// consumers don't see a tail of never-touched interfaces.
    ///
    /// [`interface_throughput`]: CentralRouter::interface_throughput
    iface_count: usize,
    /// Opt-in OGM authentication state.  `None` (the default) leaves the router
    /// in its open, pre-auth behavior.  When `Some`, the router signs the OGMs
    /// it emits and drops incoming OGMs that do not verify against the mesh
    /// trust anchor — segregating this mesh from others sharing the medium.
    auth: Option<OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT_CERT_REQUESTS, PENDING_REPLIES>>,
    /// The [`key_generation`](auth::OgmAuth::key_generation) this router last
    /// reconciled the engine's next-hop proofs against.
    ///
    /// Purely a skip: [`set_auth_time`](Self::set_auth_time) runs on every pass
    /// of a driver loop, and the sweep it guards has nothing to do unless a
    /// key has actually stopped being reachable since the last one. Starts at
    /// zero, which is also a fresh `OgmAuth`'s generation, so a router that has
    /// evicted nothing never sweeps — correct, since it has no stale proof to
    /// find. `set_auth` installs a *new* `OgmAuth` whose generation restarts at
    /// zero, but that path clears `proven` outright, so there is nothing for a
    /// missed sweep to leave behind.
    swept_key_generation: u32,
    /// The [`revocations_generation`](auth::OgmAuth::revocations_generation)
    /// of the last auth state this router dropped to go inert, so the next
    /// install carries on from it instead of restarting at zero.
    dropped_revocations_generation: u32,
    /// The node's nonce session while no auth state is installed (design 51
    /// §4.2): at startup before a credential is restored, on a node with none,
    /// and after a revocation drops one. `None` whenever
    /// [`auth`](Self::auth) is `Some`, which then holds it, so the session is
    /// in one place at a time.
    nonce_session: Option<auth::NonceSession>,
    /// Set when auth is installed on a router that had none, which therefore
    /// carried no revocations over. Drained by
    /// [`take_revocation_restore_needed`](Self::take_revocation_restore_needed).
    revocation_restore_needed: bool,
    /// Fail-closed policy: when `true`, this node must not act as a mesh router
    /// (process, forward, deliver, or originate any mesh traffic) until a valid
    /// membership cert is installed via [`set_auth`](CentralRouter::set_auth).
    /// `false` (the default) preserves the historical behavior where a node
    /// with no cert yet still routes in the open, unauthenticated mode. See
    /// [`auth_locked`](CentralRouter::auth_locked).
    require_auth: bool,
    /// The revocation this node was removed from the mesh by, once it has
    /// heard one. `Some` is the self-revoked latch: the node is inert
    /// regardless of [`require_auth`](Self::require_auth), and stays that way
    /// until an authority re-admits it with a certificate the record does not
    /// cancel (see [`set_auth`](CentralRouter::set_auth)).
    ///
    /// Deliberately not expressed by flipping `require_auth`, which was the
    /// obvious shortcut and is wrong: that flag is remotely settable over the
    /// management API's self-key tier and persists, so one request would clear
    /// the lock — and clear it into a state *more* open than before the
    /// revocation, since a router with no auth state skips OGM verification
    /// entirely rather than failing closed.
    self_revocation: Option<wayfinder_auth::RevocationRecord>,
    /// The same record, awaiting collection by the host layer so it can be
    /// persisted and alarmed on. Drained by
    /// [`take_self_revocation`](CentralRouter::take_self_revocation).
    ///
    /// Separate from the latch above because they have different lifetimes:
    /// the latch lasts until re-admission, this is a one-shot report. The
    /// `no_std` core cannot write files or reach the alarm board, so the
    /// reaction it *can* perform happens immediately and the rest is handed
    /// out through here.
    pending_self_revocation: Option<wayfinder_auth::RevocationRecord>,
    /// Lazy cert distribution: when `true`, [`poll`](CentralRouter::poll)
    /// emits an OGM cert fingerprint instead of the full cert (see
    /// [`OgmAuth::augment_ogm_lazy`]). `false` (the default) preserves
    /// today's behavior. Set from
    /// [`Config::lazy_cert_distribution`](crate::config::Config::lazy_cert_distribution)
    /// via [`set_lazy_cert_distribution`](CentralRouter::set_lazy_cert_distribution).
    /// Receiving already tolerates both wire forms unconditionally (see
    /// [`OgmAuth::verify_ogm`]); only what this node *emits* is gated.
    lazy_cert_distribution: bool,
    /// Whether [`poll`](CentralRouter::poll) has already logged an OGM
    /// augmentation failure at `warn!`. A link too small for the certificate
    /// and signature fails on every OGM interval for the life of the node, so
    /// the first failure warns and every later one is a `trace!` (design 45
    /// §3.4). Never cleared: the condition is configuration, not an event.
    ogm_augment_failure_warned: bool,
    /// Count of locally originated host frames dropped because they did not fit
    /// in the transmit buffer once wrapped in mesh encapsulation — i.e. the host
    /// sent a frame larger than the mesh can carry (a misconfigured MTU).  A
    /// bounded, here-and-now signal an operator can query; the first such drop
    /// also logs a single `warn!` so it is not entirely silent.
    oversize_drops: u32,
    /// Multicast destinations lost with a group that could not be emitted —
    /// see [`mcast_group_drops`](CentralRouter::mcast_group_drops).
    mcast_group_drops: u32,
    /// Listeners this node could not route to when *originating* a multicast —
    /// see [`mcast_unroutable_local`](CentralRouter::mcast_unroutable_local).
    mcast_unroutable_local: u32,
    /// Whether this node currently has a runtime configuration override
    /// successfully applied (via [`apply_runtime_trickle_config`](CentralRouter::apply_runtime_trickle_config)
    /// or any future method that installs one), as opposed to running purely
    /// off its startup configuration. Only ever set on a successful
    /// application, never on a rejected one. Sticky: once set, stays set for
    /// the life of the process. See [`runtime_config_active`](CentralRouter::runtime_config_active).
    runtime_config_active: bool,
    /// Smoothed rate of directed frames dropped for want of a pairwise key with
    /// the chosen next hop. Lives here, not in a driver, so an embedded node —
    /// which has no driver loop — reports it too.
    untaggable_drop_rate: RateEstimator,
    /// Per-interface participation features, indexed by interface registration
    /// order (`iface_idx`).  Gates which traffic classes this node sends and
    /// receives on each link: an OGM/broadcast/unicast is dropped on ingress or
    /// suppressed on egress when the corresponding [`LinkFeatures`] flag is off.
    /// Defaults to full participation ([`LinkFeatures::default`]) for every
    /// interface, so an unconfigured link behaves exactly as before.
    ///
    /// [`LinkFeatures`]: crate::features::LinkFeatures
    link_features: [crate::features::LinkFeatures; INTERFACES],
    /// How fast each interface is, indexed by interface registration order
    /// (`iface_idx`). See [`set_link_speed`](CentralRouter::set_link_speed).
    link_speeds: [crate::link::LinkSpeed; INTERFACES],
    /// Other nodes' OGMs waiting to be re-flooded. See
    /// [`pace_refloods`](CentralRouter::pace_refloods).
    refloods: crate::reflood::RefloodQueue<INTERFACES>,
    /// Per-interface human-readable names, indexed by interface registration
    /// order (`iface_idx`).  Empty means unnamed.  Purely display metadata for
    /// the management API — no routing decision reads them and they never reach
    /// the wire — but they live here rather than in a driver so an embedded node
    /// with no host-side event loop reports the same labels a host node does.
    iface_names: [InterfaceName; INTERFACES],
    /// The reachability-probe session this node is currently running, if any.
    ///
    /// One at a time, and a new one replaces it. That is a deliberate bound
    /// rather than a simplification: a probe session is an operator's
    /// diagnostic, and a node able to run several would be a node able to be
    /// asked, over the management API, to spend an unbounded amount of its
    /// airtime. See [`ping`](crate::ping) for why the session lives here at
    /// all rather than in the client that started it.
    ping: Option<crate::ping::PingSession>,
    /// Handle to issue to the next session. Monotonic, never zero — zero is
    /// how "no session" is spelled over the management API — so a client
    /// polling a session that has since been displaced is told so rather than
    /// shown its successor's numbers.
    next_ping_seq: u32,
    /// The probe sequence number the next session's first probe will carry.
    ///
    /// Node-wide and monotonic, **not** restarted per session, because a reply
    /// names only `(orig, seqno)` — nothing says which session sent it. An
    /// operator restarting a ping against a host that has not answered yet
    /// would otherwise have the old session's in-flight replies credited to the
    /// new session's identically-numbered probes, stamping a round trip
    /// measured from the wrong send. Handing each session a fresh block instead
    /// makes that collision unreachable within any timeout.
    next_probe_seqno: u16,
    /// How much of this node's own traffic arrived (design 46).
    sent_ledger: SourceLedger<TRACKED_DESTS>,
    /// What this node owes a delivery report for (design 46).
    received_ledger: ReceiverLedger<REPORTING_SOURCES>,
    /// Tracked packets that changed neither ledger, by reason.
    delivery_counters: DeliveryCounters,
}

impl CentralRouter {
    /// A router at the default capacities.
    ///
    /// Kept on the fully-defaulted type rather than the generic impl below: a
    /// struct's default const parameters do not drive inference in expression
    /// position, so a generic `CentralRouter::new` would force every call site
    /// to name all thirteen capacities (`E0284`). A constrained node builds one
    /// with [`with_capacities`](CentralRouter::with_capacities), usually
    /// through [`router_for!`](crate::router_for).
    pub fn new(self_ident: Mac) -> Self {
        Self::with_capacities(self_ident)
    }
}

impl<
    const ORIGINATORS: usize,
    const INTERFACES: usize,
    const MCAST_MEMBERS: usize,
    const LOCAL_MCAST: usize,
    const IDENT_TABLE: usize,
    const IDENT_LIVE: usize,
    const LINK_QUALITY: usize,
    const NEIGHBOR_KEYS: usize,
    const REVOKED: usize,
    const IN_FLIGHT_CERT_REQUESTS: usize,
    const PENDING_REPLIES: usize,
    const TRACKED_DESTS: usize,
    const REPORTING_SOURCES: usize,
>
    CentralRouter<
        ORIGINATORS,
        INTERFACES,
        MCAST_MEMBERS,
        LOCAL_MCAST,
        IDENT_TABLE,
        IDENT_LIVE,
        LINK_QUALITY,
        NEIGHBOR_KEYS,
        REVOKED,
        IN_FLIGHT_CERT_REQUESTS,
        PENDING_REPLIES,
        TRACKED_DESTS,
        REPORTING_SOURCES,
    >
{
    /// Create a router for the node with address `self_ident`, with an empty
    /// routing engine, link-quality table, rate estimators, and authentication
    /// disabled.
    pub fn with_capacities(self_ident: Mac) -> Self {
        Self {
            batman: BatmanEngine::new(self_ident),
            ident_table: IdentTable::new(),
            link_quality: LinkQualityTable::new(),
            rx_rates: [RateEstimator::default(); INTERFACES],
            tx_rates: [RateEstimator::default(); INTERFACES],
            tx_drops: [crate::load::TxDrops::default(); INTERFACES],
            class_drops: [crate::load::ClassDrops::default(); INTERFACES],
            staging_drops: 0,
            staging_share: crate::load::LossShare::default(),
            iface_count: 0,
            auth: None,
            swept_key_generation: 0,
            dropped_revocations_generation: 0,
            nonce_session: None,
            revocation_restore_needed: false,
            require_auth: false,
            self_revocation: None,
            pending_self_revocation: None,
            lazy_cert_distribution: false,
            ogm_augment_failure_warned: false,
            oversize_drops: 0,
            mcast_group_drops: 0,
            mcast_unroutable_local: 0,
            runtime_config_active: false,
            untaggable_drop_rate: RateEstimator::default(),
            link_features: [crate::features::LinkFeatures::default(); INTERFACES],
            link_speeds: [crate::link::LinkSpeed::default(); INTERFACES],
            refloods: crate::reflood::RefloodQueue::new(u32::from_le_bytes([
                self_ident.0[2],
                self_ident.0[3],
                self_ident.0[4],
                self_ident.0[5],
            ])),
            // `InterfaceName` isn't `Copy`, so the array-repeat shorthand the
            // other per-interface banks use doesn't apply here.
            iface_names: core::array::from_fn(|_| InterfaceName::new()),
            ping: None,
            next_ping_seq: 1,
            next_probe_seqno: 0,
            sent_ledger: SourceLedger::new(),
            received_ledger: ReceiverLedger::new(),
            delivery_counters: DeliveryCounters::default(),
        }
    }

    /// Set interface `idx`'s human-readable name (from that link's `name:`
    /// config, or a fallback derived from its transport), and register the
    /// interface so it is reported from startup — the same registration
    /// contract as [`set_link_features`](Self::set_link_features).
    ///
    /// An empty `name` clears the interface back to unnamed. A name longer than
    /// [`MAX_INTERFACE_NAME_LEN`] is truncated at the last character boundary
    /// that fits rather than rejected: the name is display metadata, and a
    /// clipped label still identifies the interface where an anonymous one
    /// would not. Out-of-range indices (`>= ``INTERFACES`) are ignored.
    pub fn set_interface_name(&mut self, idx: usize, name: &str) {
        if idx >= INTERFACES {
            return;
        }
        // Clip on a character boundary: the name is handed back out as `&str`,
        // so a byte-wise cut through a multi-byte codepoint is unrepresentable.
        let mut end = name.len().min(MAX_INTERFACE_NAME_LEN);
        while end > 0 && !name.is_char_boundary(end) {
            end -= 1;
        }
        self.iface_names[idx] = InterfaceName::try_from(&name[..end])
            .unwrap_or_else(|_| unreachable!("clipped to the string's own capacity"));
        self.touch_iface(idx);
    }

    /// Interface `idx`'s human-readable name, or `None` when it has never been
    /// named (or `idx` is out of range) — letting a consumer distinguish an
    /// unnamed interface from one deliberately named, and fall back to
    /// displaying the index itself.
    pub fn interface_name(&self, idx: usize) -> Option<&str> {
        self.iface_names
            .get(idx)
            .map(InterfaceName::as_str)
            .filter(|n| !n.is_empty())
    }

    /// Set the per-link participation [`features`](crate::features::LinkFeatures)
    /// for interface `idx` (from that link's `features:` config), and register
    /// the interface so its throughput is reported from startup.  Out-of-range
    /// indices (`>= ``INTERFACES`) are ignored.  Call once per interface
    /// at driver wiring time; the default for an unconfigured interface is full
    /// participation, so a link that never calls this behaves exactly as before.
    /// A running node changes features through
    /// [`apply_runtime_link_features`](Self::apply_runtime_link_features).
    pub fn set_link_features(&mut self, idx: usize, features: crate::features::LinkFeatures) {
        if idx < INTERFACES {
            self.link_features[idx] = features;
            self.batman.set_sends_data(idx, features.tx_data);
            self.touch_iface(idx);
        }
    }

    /// The participation features configured for interface `idx` — full
    /// participation ([`LinkFeatures::default`](crate::features::LinkFeatures)) for
    /// an unconfigured or out-of-range index.
    pub fn link_features(&self, idx: usize) -> crate::features::LinkFeatures {
        self.link_features.get(idx).copied().unwrap_or_default()
    }

    /// Set how fast interface `idx` is, which decides between two links to the
    /// same neighbour (design 52). Out-of-range indices are ignored. Call once
    /// per interface at driver wiring time with what the link declares
    /// ([`LinkT::speed`](crate::link::LinkT::speed)); an unset interface is
    /// [`LinkSpeed::Medium`](crate::link::LinkSpeed::Medium).
    pub fn set_link_speed(&mut self, idx: usize, speed: crate::link::LinkSpeed) {
        if let Some(slot) = self.link_speeds.get_mut(idx) {
            *slot = speed;
        }
    }

    /// Make this node's answers to other nodes' OGMs, its re-floods and its
    /// `OgmEcho`s, wait a short random time (design 61). A driver calls this once at wiring time, and by
    /// doing so promises to call [`poll_reflood`](Self::poll_reflood) whenever
    /// [`next_reflood_after`](Self::next_reflood_after) comes due: nothing else
    /// sends what waits. Until it is called every one leaves at once.
    pub fn pace_refloods(&mut self) {
        self.refloods.enabled = true;
    }

    /// The longest a re-flood or an echo waits on interface `idx`: the
    /// [window of its speed](crate::link::LinkSpeed::reflood_window), but at
    /// most a quarter of its `i_min`, so that a wait stays short beside the gap
    /// between two OGMs. Zero for an interface with no OGM schedule.
    pub fn reflood_window(&self, idx: usize) -> Duration {
        let i_min = self.batman.ogm_timers.get(idx).map(|t| t.i_min());
        let speed = self.link_speed(idx).reflood_window();
        i_min.map_or(Duration::ZERO, |i_min| speed.min(i_min / 4))
    }

    /// Time from `now` until the next waiting re-flood or echo leaves, or `None` when
    /// none waits. A driver that sleeps must wake for it.
    pub fn next_reflood_after(&self, now: Duration) -> Option<Duration> {
        self.refloods.next_due().map(|at| at.saturating_sub(now))
    }

    /// Write the next re-flood or echo due by `now` into `tx_buf`, with the interface
    /// it leaves on. Call until it returns `None`.
    ///
    /// A re-flood describes the route this node has now, not the one it had when the
    /// OGM arrived, and is dropped if that route is gone. The interface's
    /// transmit gate ([`link_may_tx`](Self::link_may_tx)) has been consulted.
    pub fn poll_reflood<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<(usize, LinkFrameData<'tx>)> {
        if self.auth_locked() {
            self.refloods.clear();
            return None;
        }
        while let Some(due) = self.refloods.due(now) {
            let (reflood::Due::Reflood(_, idx) | reflood::Due::Echo(_, idx)) = due;
            // An echo is gated as a re-flood is.
            if !self.link_may_tx(idx, Some(BatmanPacketType::Ogm), Classified::CONTROL) {
                self.refloods.sent(due);
                continue;
            }
            let len = match due {
                reflood::Due::Reflood(slot, _) => {
                    let ogm = self.refloods.ogm(slot);
                    let Some(len) = self.batman.refresh_reflood(now, ogm, tx_buf) else {
                        trace_drop("no route left to offer when its OGM was due to be re-flooded");
                        self.refloods.forget(slot);
                        continue;
                    };
                    self.batman.note_reflooded(now, tx_buf.get(..len)?);
                    len
                }
                reflood::Due::Echo(slot, _) => {
                    let echo = self.refloods.echo(slot)?;
                    tx_buf
                        .get_mut(..OGM_ECHO_LEN)?
                        .copy_from_slice(echo.as_bytes());
                    OGM_ECHO_LEN
                }
            };
            self.refloods.sent(due);
            return Some((
                idx,
                LinkFrameData {
                    dst: Mac::BROADCAST,
                    protocol: ETH_P_BATMAN,
                    payload: tx_buf.get(..len)?,
                },
            ));
        }
        None
    }

    /// How many re-floods and echoes left without their random wait because
    /// [`HELD_REFLOODS`](crate::reflood::HELD_REFLOODS) or
    /// [`HELD_ECHOES`](crate::reflood::HELD_ECHOES) were already waiting, or
    /// because the OGM was over
    /// [`HELD_OGM_LEN`](crate::reflood::HELD_OGM_LEN). A fast climb means more
    /// OGMs arrive within one wait than this node can hold, and its neighbours'
    /// re-floods may collide again.
    pub fn refloods_unheld(&self) -> u32 {
        self.refloods.unheld()
    }

    /// Keep `reply`, what the engine answered the OGM in `frame` with, off the
    /// air for now: a re-flood by holding it, an `OgmEcho` by letting a held
    /// re-flood do its job, or by holding it if there is none. `false` if it must be sent at once.
    fn pace_reflood(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &LinkFrame,
        reply: &[u8],
    ) -> bool {
        if !self.refloods.enabled {
            return false;
        }
        let windows = core::array::from_fn(|idx| self.reflood_window(idx));
        match reply.first().copied().and_then(BatmanPacketType::from_u8) {
            Some(BatmanPacketType::Ogm) => {
                self.refloods.hold(now, reply, self.iface_count, &windows)
            }
            Some(BatmanPacketType::OgmEcho) => {
                // The re-flood only answers where it will be sent.
                let reflooded =
                    self.link_may_tx(iface_idx, Some(BatmanPacketType::Ogm), Classified::CONTROL)
                        && batman::wire::BatmanOgmPacket::ref_from_prefix(&frame.payload)
                            .is_ok_and(|(ogm, _)| self.refloods.absorb(ogm));
                // An echo goes out everywhere: one that comes back on another
                // interface still proves the one the OGM left on.
                reflooded
                    || batman::wire::BatmanOgmEchoPacket::read_from_prefix(reply).is_ok_and(
                        |(echo, _)| {
                            self.refloods
                                .hold_echo(now, echo, self.iface_count, &windows)
                        },
                    )
            }
            _ => false,
        }
    }

    /// How fast interface `idx` is taken to be; the default for an unset or
    /// out-of-range index.
    pub fn link_speed(&self, idx: usize) -> crate::link::LinkSpeed {
        self.link_speeds.get(idx).copied().unwrap_or_default()
    }

    /// Whether the challenge just issued to `neighbor` goes out interface
    /// `idx` (design 52 §4).
    ///
    /// The first challenge of a round goes only to the fastest links that carry
    /// data, and once one has been missed they go to every link. The interface
    /// a neighbour answers on is the one its traffic takes, so this is what
    /// makes that the fast one. The choice rests on this node's configuration
    /// and on `neighbor`'s silence, never on where a frame claiming to be from
    /// it was heard, which anyone could forge.
    pub fn challenge_covers(&self, neighbor: Mac, idx: usize) -> bool {
        let carries = |i: &usize| {
            self.link_may_tx(
                *i,
                Some(BatmanPacketType::NextHopChallenge),
                Classified::CONTROL,
            )
        };
        if !carries(&idx) {
            return false;
        }
        let fastest = (0..self.iface_count)
            .filter(carries)
            .map(|i| self.link_speed(i))
            .max();
        self.batman.challenge_missed(neighbor) || Some(self.link_speed(idx)) >= fastest
    }

    /// Whether interface `idx`'s features permit **transmitting** an outgoing
    /// BATMAN frame of sub-type `packet_type` onto it.  OGM re-floods require
    /// and their `OgmEcho` answers require [`tx_ogm`] and [`rx_data`]: a
    /// re-flood offers a route through this node, and either one shows the
    /// sender that this node hears it there, which verifies the link for the
    /// sender's own route to this node (design 30). Where this node takes no
    /// data in it can honour neither.  Data-plane frames (flooded broadcasts and directed
    /// unicast/multicast) require [`tx_data`]; any other sub-type (notably the
    /// lazy-cert control packets, which carry their own signature) is always
    /// permitted, as is `None` — a non-BATMAN frame or a sub-type this build
    /// does not recognise.  The driver's egress fan-out consults this per
    /// candidate interface so a partially participating link never puts a
    /// suppressed class on the wire.
    ///
    /// [`tx_ogm`]: crate::features::LinkFeatures::tx_ogm
    /// [`rx_data`]: crate::features::LinkFeatures::rx_data
    /// [`tx_data`]: crate::features::LinkFeatures::tx_data
    ///
    /// `class` is what [`classify`](Self::classify) read from the frame. A
    /// frame the features let through is also held to the link's lowest class
    /// ([`tx_priority_min`](Self::tx_priority_min), design 72 §3.2), unless
    /// it always passes.
    pub fn link_may_tx(
        &self,
        idx: usize,
        packet_type: Option<BatmanPacketType>,
        class: crate::class::Classified,
    ) -> bool {
        (class.always_passes || class.class >= self.tx_priority_min(idx))
            && self.features_may_tx(idx, packet_type)
    }

    /// [`link_may_tx`](Self::link_may_tx), and on a refusal
    /// [`record_gated`](Self::record_gated). What a sender asks before it
    /// sends; a check that sends nothing asks `link_may_tx`.
    pub fn gate_tx(
        &mut self,
        idx: usize,
        packet_type: Option<BatmanPacketType>,
        class: crate::class::Classified,
    ) -> bool {
        let passes = self.link_may_tx(idx, packet_type, class);
        if !passes {
            self.record_gated(idx, packet_type, class);
        }
        passes
    }

    /// Record that [`link_may_tx`](Self::link_may_tx) refused a frame a
    /// sender was about to send on interface `idx`. Counted for
    /// [`interface_class_drops`](Self::interface_class_drops) only if its class
    /// alone held it back (design 72 §3.6). Cold and out of line: a flood asks
    /// `link_may_tx` on every link, and its passing path must cost no more.
    #[cold]
    #[inline(never)]
    pub fn record_gated(
        &mut self,
        idx: usize,
        packet_type: Option<BatmanPacketType>,
        class: crate::class::Classified,
    ) {
        // Not moot after the caller's `link_may_tx`: its `false` merges a
        // feature refusal with a class one, and only the class one counts.
        if !class.always_passes
            && self.features_may_tx(idx, packet_type)
            && let Some(drops) = self.class_drops.get_mut(idx)
        {
            drops.note(class.class);
        }
    }

    /// The frames interface `idx` held below its lowest class since startup
    /// (design 72 §3.6). `None` for `idx >= `[`num_interfaces`](Self::num_interfaces).
    pub fn interface_class_drops(&self, idx: usize) -> Option<crate::load::ClassDrops> {
        (idx < self.iface_count).then(|| self.class_drops[idx])
    }

    /// The lowest class of user data interface `idx` sends: its
    /// [`tx_priority_min`](crate::features::LinkFeatures::tx_priority_min),
    /// or unset, `Normal` on a [`Slow`](crate::link::LinkSpeed::Slow) link and
    /// `Bulk` elsewhere (design 72 §3.2).
    pub fn tx_priority_min(&self, idx: usize) -> crate::class::TrafficClass {
        use crate::class::TrafficClass;
        self.link_features(idx)
            .tx_priority_min
            .unwrap_or(match self.link_speed(idx) {
                crate::link::LinkSpeed::Slow => TrafficClass::Normal,
                _ => TrafficClass::Bulk,
            })
    }

    /// The class of an outgoing mesh packet, `packet` being the BATMAN packet
    /// from its type byte on (design 72 §3.1). A broadcast is this node's own
    /// when its origin is this node, and relayed otherwise. Any certificate
    /// request or reply is read as relayed, since its header names no sender:
    /// that lowers only its class, never whether it is sent.
    // Out of line: inlined into each board's driver poll it cost the WL55 196 B.
    #[inline(never)]
    pub fn classify(&self, packet: &[u8]) -> crate::class::Classified {
        let relayed = BatmanBroadcastPacket::ref_from_prefix(packet).map_or(true, |(h, _)| {
            h.packet_type != BatmanPacketType::Bcast.as_u8() || h.orig != self.batman.self_ident
        });
        crate::class::TrafficClass::of(packet, relayed)
    }

    /// The part of [`link_may_tx`](Self::link_may_tx) the link's on/off
    /// features decide.
    fn features_may_tx(&self, idx: usize, packet_type: Option<BatmanPacketType>) -> bool {
        let f = self.link_features(idx);
        match packet_type {
            // The echo is the answer an OGM re-flood would otherwise give.
            // Either verifies a route into this node, which a link that takes
            // no data in could not honour (wf-a4z6). This node's own OGM is
            // emitted per link and is not gated here.
            Some(BatmanPacketType::Ogm) | Some(BatmanPacketType::OgmEcho) => f.tx_ogm && f.rx_data,
            Some(BatmanPacketType::Bcast)
            | Some(BatmanPacketType::Unicast)
            | Some(BatmanPacketType::UnicastTracked)
            | Some(BatmanPacketType::UnicastTrackedOpen)
            | Some(BatmanPacketType::Mcast) => f.tx_data,
            // A report exists only because data flows, so a link set to carry
            // no data stays quiet. A flow whose way back crosses such a link
            // reads as lost at its source (design 46 §3.7).
            Some(BatmanPacketType::DeliveryReport) | Some(BatmanPacketType::DeliveryReportOpen) => {
                f.tx_data
            }
            // A next-hop challenge rides the data gate: proof exists to decide
            // which neighbor may *carry data*, so on a link that never transmits
            // data it buys nothing and costs a challenge per unproven neighbor per
            // refresh interval — on a duty-cycle-limited link an operator
            // explicitly asked to stay quiet. Named rather than left to the
            // catch-all below, so adding a packet type is a decision instead of
            // a default.
            Some(BatmanPacketType::NextHopChallenge) => f.tx_data,
            // The response proves this node to the challenger, for the
            // challenger's data *into* it over this link, so it rides the
            // receive gate: a link that takes no data in drops that data
            // (wf-69ls), while one that only sends none still takes it.
            Some(BatmanPacketType::NextHopResponse) => f.rx_data,
            // Design 73 §4: a question is about where this node sends data, so
            // it rides the data gate like a challenge; the vouch answers for
            // data *into* its sender, so it rides the receive gate like a
            // response.
            Some(BatmanPacketType::RouteQuestion) => f.tx_data,
            Some(BatmanPacketType::RouteVouch) => f.rx_data,
            // A reachability probe rides the data gate for the plainest of
            // reasons: it exists to prove the data path. On a link that carries
            // no data it proves nothing, while still spending airtime an
            // operator explicitly asked to keep quiet. Named rather than left
            // to the catch-all below, so adding a packet type stays a decision.
            Some(BatmanPacketType::EchoRequest) | Some(BatmanPacketType::EchoReply) => f.tx_data,
            _ => true,
        }
    }

    /// Smoothed frames/sec at which this node sends `CertReq` (lazy-cert-
    /// distribution fetches), evaluated as of `now`. A rising rate signals
    /// growing cert-cache churn or a misresolving fingerprint.
    ///
    /// Zero on a node with auth disabled, which is not a gap: lazy
    /// distribution is a thing an authenticated mesh does, so there is no
    /// `CertReq` for an unauthenticated node to have sent.
    pub fn cert_req_tx_rate(&self, now: Duration) -> f64 {
        self.auth.as_ref().map_or(0.0, |a| a.cert_req_tx_rate(now))
    }

    /// Smoothed frames/sec at which this node sends `CertReply` (answering
    /// `CertReq`s as the requested originator), evaluated as of `now`. A
    /// rising rate signals this node is serving cert lookups for many peers.
    ///
    /// Zero when auth is disabled — see
    /// [`cert_req_tx_rate`](Self::cert_req_tx_rate).
    pub fn cert_reply_tx_rate(&self, now: Duration) -> f64 {
        self.auth
            .as_ref()
            .map_or(0.0, |a| a.cert_reply_tx_rate(now))
    }

    /// Record one directed frame dropped because this node holds no pairwise
    /// key for the next hop it would have gone to.
    ///
    /// Called by the driver's dispatch planning, which is where the decision is
    /// made; the state is kept here so every target reports it, driver or not.
    pub fn record_untaggable_drop(&mut self, now: Duration) {
        self.untaggable_drop_rate.observe(now, 0);
    }

    /// Smoothed frames/sec at which directed frames are being dropped for want
    /// of a pairwise key with their next hop, evaluated as of `now`.
    ///
    /// The drop is silent from the sender's point of view — the route resolved,
    /// the frame simply never went out — so this is the only signal that it is
    /// happening. Sustained non-zero means traffic is aimed at a next hop this
    /// node cannot authenticate to.
    pub fn untaggable_drop_rate(&self, now: Duration) -> f64 {
        self.untaggable_drop_rate.rate(now).1
    }

    /// Number of locally originated host frames dropped because they exceeded
    /// the mesh's carrying capacity once encapsulated.  A non-zero value means
    /// the host MTU is set too high for the mesh links (see
    /// [`TapConfig::DEFAULT_MTU`](crate::config::TapConfig::DEFAULT_MTU)).
    pub fn oversize_drops(&self) -> u32 {
        self.oversize_drops
    }

    /// Number of relayed frames (OGM re-floods, broadcast re-floods, unicast/
    /// multicast relays) dropped because they didn't fit an egress link's
    /// buffer — i.e. this node received a frame on a link whose MTU is larger
    /// than another of its links.  Distinct from [`oversize_drops`], which
    /// only counts locally originated frames.
    ///
    /// [`oversize_drops`]: CentralRouter::oversize_drops
    pub fn relay_oversize_drops(&self) -> u32 {
        self.batman.relay_oversize_drops()
    }

    /// How many certificates this node has admitted while judging no validity
    /// window at all — the direct measure of how much passive
    /// revocation-by-expiry is not being enforced here (design 20 §7).
    ///
    /// Counts *admissions*, not distinct certificates: every verified OGM
    /// re-caches its originator, so under a sustained unclocked posture this
    /// tracks receptions rather than peers. Read it as "has this happened, and
    /// roughly how much", not as a population count.
    ///
    /// Nonzero means this node has been routing on credentials it could not
    /// date. That is a supported state on a board with no anchor, and the whole
    /// point of surfacing it is that the node otherwise looks, and is, healthy:
    /// `AlarmKind::ClockUnsynchronized` says the condition holds *now*, and this
    /// says how much of it has already happened.
    ///
    /// Zero when authentication is off, which is exactly true — a node
    /// admitting no certificates admits none unjudged.
    pub fn unjudged_cert_admissions(&self) -> u32 {
        self.auth
            .as_ref()
            .map_or(0, |auth| auth.unjudged_admissions())
    }

    /// How many sequence-number high-waters this node has resynchronised —
    /// concluded its own recorded state, rather than the frame in front of it,
    /// was what was wrong. Covers both the broadcast and OGM spaces.
    ///
    /// A correction is bounded by a 30-second protection window, so a slow
    /// climb is ordinary (a member rebooting re-emits low sequence numbers). A
    /// *fast* climb means something is repeatedly pushing a high-water out of
    /// band — see `docs/design/implemented/09-mesh-auth-gaps.md` §8.11.
    pub fn seqno_resyncs(&self) -> u32 {
        self.batman.seqno_resyncs()
    }

    /// How many OGMs this node declined to re-flood while an originator's
    /// high-water was under correction.
    ///
    /// The one signal that names a harm this node inflicts on *other* nodes
    /// rather than suffers itself: while it is true, this node keeps its own
    /// route to that member and stops propagating the member's OGMs, so
    /// everything behind this node loses the route with nothing on their side
    /// to explain it.
    pub fn ogm_refloods_suppressed(&self) -> u32 {
        self.batman.ogm_refloods_suppressed()
    }

    /// How many times a better path took the slot of one a full record already
    /// held, across every originator: see
    /// [`batman::BatmanEngine::path_displacements`].
    pub fn path_displacements(&self) -> u32 {
        self.batman.path_displacements()
    }

    /// How many OGMs this node dropped as its own re-flood, echoed back by a
    /// neighbour — see [`batman::BatmanEngine::ogm_echoes_dropped`].
    pub fn ogm_echoes_dropped(&self) -> u32 {
        self.batman.ogm_echoes_dropped()
    }

    /// How many OGMs this node refused to re-flood because the sender's TVLV
    /// tail could not be parsed — see
    /// [`batman::BatmanEngine::ogm_tails_malformed`].
    pub fn ogm_tails_malformed(&self) -> u32 {
        self.batman.ogm_tails_malformed()
    }

    /// How many originators a full broadcast dedup table has evicted to admit
    /// a new one — the churn signal the saturating `broadcast_dedup` occupancy
    /// gauge cannot give. See
    /// [`batman::BatmanEngine::broadcast_dedup_evictions`].
    pub fn broadcast_dedup_evictions(&self) -> u32 {
        self.batman.broadcast_dedup_evictions()
    }

    /// How many flooded broadcasts this node refused as out of band against
    /// the originator's dedup high-water — the signal of a member whose
    /// broadcasts are being suppressed, which duplicates never move. See
    /// [`batman::BatmanEngine::broadcast_seqno_refusals`].
    pub fn broadcast_seqno_refusals(&self) -> u32 {
        self.batman.broadcast_seqno_refusals()
    }

    /// How many next-hop proofs this node has dropped because the pairwise key
    /// they were answered with stopped being usable.
    ///
    /// A steady climb means neighbour certificates are lapsing without renewal,
    /// or the neighbour key cache is churning under pressure — different
    /// remedies, but both begin here. Zero when auth is disabled, which has no
    /// proofs to sweep. See `docs/design/implemented/09-mesh-auth-gaps.md`
    /// §8.10.
    pub fn proofs_swept(&self) -> u32 {
        self.batman.proofs_swept()
    }

    /// Multicast destination groups this node routed but could not put on the
    /// wire — the rebuilt frame did not fit the transmit scratchpad, or the
    /// shell's staging refused it.
    ///
    /// Counts **destinations**, not groups: one refused group can be several
    /// listeners, and the listener count is what an operator is trying to
    /// account for. Distinct from the engine's
    /// [`mcast_emit_overflows`](Self::mcast_emit_overflows), which is the
    /// engine declining to plan a group at all; this is a group that was
    /// planned and then lost on the way out.
    pub fn mcast_group_drops(&self) -> u32 {
        self.mcast_group_drops
    }

    /// Record `dests` multicast destinations lost with a group that could not
    /// be emitted. Called by the driver, which owns the transmit buffers the
    /// failure comes from; the count lives here so an embedded node has it too.
    pub fn record_mcast_group_drop(&mut self, dests: usize) {
        self.mcast_group_drops = self.mcast_group_drops.saturating_add(dests as u32);
    }

    /// Listeners dropped when this node *originated* a multicast — it held no
    /// proven next hop for them, or the caller passed more than
    /// [`MCAST_FANOUT`] of them.
    ///
    /// Worse than the relay-side [`mcast_unroutable_dests`](Self::mcast_unroutable_dests):
    /// this node is the source, so the listener receives nothing at all rather
    /// than losing one path among several.
    pub fn mcast_unroutable_local(&self) -> u32 {
        self.mcast_unroutable_local
    }

    /// Multicast frames refused whole for a destination list past capacity.
    pub fn mcast_oversize_lists(&self) -> u32 {
        self.batman.mcast_oversize_lists()
    }

    /// Multicast destinations dropped for want of a route — the quiet failure
    /// of multi-destination multicast.
    pub fn mcast_unroutable_dests(&self) -> u32 {
        self.batman.mcast_unroutable_dests()
    }

    /// Destination groups the engine could not hand to the shell's sink.
    pub fn mcast_emit_overflows(&self) -> u32 {
        self.batman.mcast_emit_overflows()
    }

    /// Record one oversize-drop of a local host frame.  Emits a single `warn!`
    /// on the first occurrence — enough for an operator to notice a bad MTU —
    /// then only bumps the counter, so a host looping oversize frames cannot
    /// flood the logs on this hot path.
    fn note_oversize_drop(&mut self) {
        if self.oversize_drops == 0 {
            warn!("dropping host frame too large to carry over the mesh; lower the TAP MTU");
        }
        self.oversize_drops = self.oversize_drops.saturating_add(1);
    }

    /// Enable opt-in mesh authentication with the given [`OgmAuth`] state: the
    /// router will sign its emitted OGMs and reject incoming OGMs that do not
    /// verify against the mesh trust anchor.  Without this the router stays in
    /// its open, unauthenticated mode.
    ///
    /// Also turns on the next-hop proof gate (a candidate next hop must
    /// answer a pairwise challenge before it can be selected — see
    /// `docs/design/implemented/09-mesh-auth-gaps.md` §4) and resets all
    /// learned routing, link-quality, and next-hop-proof state, since it was
    /// learned under the previous (or no) auth regime and is stale the instant
    /// this node's identity/anchor changes. A route can therefore sit unusable
    /// for one challenge/response round trip immediately after this call, even
    /// to an already-known neighbor.
    ///
    /// **A renewal is the exception.** When the state being replaced holds
    /// the same identity key, certified address and trust anchor as `auth`,
    /// only `auth`'s certificate and renewal authority are taken, in place
    /// (`OgmAuth::adopt_renewed_credential`), and nothing learned is reset: a
    /// host renewing its own certificate goes on routing. Except while this
    /// node is under its own revocation, where the full install below runs:
    /// a latched node can hold auth state, after an install of a certificate
    /// the record still cancels, and only the full install judges and clears
    /// the latch.
    ///
    /// Revocations are carried over from the state being replaced. A router
    /// with no state to carry them from raises
    /// [`take_revocation_restore_needed`](Self::take_revocation_restore_needed)
    /// instead. Either way a full install's
    /// [`revocations_generation`](auth::OgmAuth::revocations_generation) is
    /// past every value this router has reported before. A renewal in place
    /// leaves the generation, and the list, as they were: nothing about them
    /// changed, so a shell has nothing new to save.
    pub fn set_auth(
        &mut self,
        mut auth: OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT_CERT_REQUESTS, PENDING_REPLIES>,
    ) {
        // A credential for the identity already installed, under the same
        // anchor, is a renewal: only the certificate's dates move, and nothing
        // learned under the old one is stale. Swapped in place, as a renewal
        // over the mesh is, rather than discarding the mesh's routes, keys and
        // proofs (wf-r3nw). A latched node takes the full path below, which is
        // the one that judges and clears the self-revocation latch. It can hold
        // auth state here: an install the record still cancels sets `auth`
        // and leaves the latch on.
        if self.self_revocation.is_none()
            && let Some(prev) = self.auth.as_mut()
            && prev.is_same_identity(&auth)
        {
            prev.adopt_renewed_credential(&auth);
            return;
        }
        debug!("updating auth state; resetting learned routing state");
        // Most of what this method discards below is scoped to the credential
        // and is genuinely stale under a new one. Two things are not, and are
        // carried over explicitly rather than left to the wholesale
        // replacement: the cert-control *send rates*, which count frames this
        // node put on the wire, and the revocations, which are the mesh's
        // statement about *other* certificates.
        // The nonce session is the node's, not the credential's: it moves to
        // the new state with its counter, so no nonce is spent twice across a
        // reinstall or a seed rotation (design 51 §4.3). A state that already
        // holds one (only a test builds that) keeps its own; its entropy is
        // independent, so its key is new.
        let carried = match self.auth.as_mut() {
            Some(prev) => prev.take_session(),
            None => self.nonce_session.take(),
        };
        if let Some(session) = carried
            && !auth.has_session()
        {
            auth.install_session(session);
        }
        let last_generation = match self.auth.as_ref() {
            Some(prev) => {
                auth.adopt_control_rates(prev);
                auth.adopt_revocations(prev);
                prev.revocations_generation()
            }
            None => {
                self.revocation_restore_needed = true;
                self.dropped_revocations_generation
            }
        };
        auth.advance_revocations_generation_past(last_generation);
        // A re-admission clears the self-revoked latch, but only if the
        // certificate being installed actually survives the record. One the
        // record still cancels leaves the node latched: peers would drop it
        // anyway, so unlocking here would produce a node that reports itself
        // enrolled while being invisible to the mesh.
        if !self.self_revocation_cancels(auth.cert()) {
            self.self_revocation = None;
        } else {
            warn!(
                "installed certificate is cancelled by the revocation this node is under; it stays inert until re-admitted with a newer one"
            );
        }
        self.auth = Some(auth);
        self.forget_deliveries();
        // A next hop must now prove itself before it can be selected. Gated on
        // auth being enabled because proof rests on pairwise keys: requiring it
        // on an unauthenticated mesh would break every route rather than
        // securing anything. See `docs/design/implemented/09-mesh-auth-gaps.md`
        // §4.
        self.batman.set_require_proof(true);
        self.refloods.clear();
        // Routes, link-quality, ident mappings, and broadcast-dedup state were
        // all learned under the previous (or no) auth regime and are stale the
        // instant this node's identity/anchor changes — drop them so the node
        // re-converges cleanly under the new auth. The neighbors do not know
        // this node under it either, and its schedule may have backed off while
        // it was silent, so it announces itself now.
        self.batman.reset();
        self.batman.announce();
        self.ident_table.clear();
        self.link_quality.clear();
    }

    /// Borrow the OGM authentication state, if enabled — for the security view
    /// and for driver-side upkeep (refreshing the clock, recording revocations).
    pub fn auth(
        &self,
    ) -> Option<&OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT_CERT_REQUESTS, PENDING_REPLIES>> {
        self.auth.as_ref()
    }

    /// Mutably borrow the OGM authentication state, if enabled.
    pub fn auth_mut(
        &mut self,
    ) -> Option<&mut OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT_CERT_REQUESTS, PENDING_REPLIES>>
    {
        self.auth.as_mut()
    }

    /// Set the fail-closed policy: when `require` is `true` and no
    /// membership cert is installed yet, the router goes [`auth_locked`]
    /// (inert on the mesh) until [`set_auth`] installs one. Typically set once
    /// at startup from [`Config::require_auth`](crate::config::Config); calling
    /// it again with `false` un-gates a node that has no cert, restoring the
    /// open (pre-auth) behavior.
    ///
    /// [`auth_locked`]: CentralRouter::auth_locked
    /// [`set_auth`]: CentralRouter::set_auth
    pub fn set_require_auth(&mut self, require: bool) {
        self.require_auth = require;
    }

    /// The fail-closed policy currently in force.  Distinct from
    /// [`auth_locked`](Self::auth_locked), which is this *and* the absence of a
    /// cert: an enrolled node reports `require_auth` without being locked.
    pub fn require_auth(&self) -> bool {
        self.require_auth
    }

    /// The [`set_require_auth`](Self::set_require_auth) counterpart for a
    /// *runtime* override (the management API's `SetConfig`): applies the new
    /// policy and marks [`runtime_config_active`](Self::runtime_config_active),
    /// mirroring
    /// [`apply_runtime_lazy_cert_distribution`](Self::apply_runtime_lazy_cert_distribution).
    /// Kept distinct from the plain setter so startup wiring never spuriously
    /// marks the node as running a runtime override.
    ///
    /// A node this unlocks announces itself at once: its schedule backed off
    /// while it was silent, and its neighbors do not know it.
    pub fn apply_runtime_require_auth(&mut self, require: bool) {
        let was_locked = self.auth_locked();
        self.require_auth = require;
        self.runtime_config_active = true;
        if was_locked && !self.auth_locked() {
            self.batman.announce();
        }
    }

    /// Set the lazy-cert-distribution policy: when `true`,
    /// [`poll`](CentralRouter::poll) emits a cert fingerprint on this node's
    /// OGMs instead of the full cert. Typically set once at startup from
    /// [`Config::lazy_cert_distribution`](crate::config::Config::lazy_cert_distribution).
    /// A flag-day cutover — every node on the mesh must be upgraded (able to
    /// resolve fingerprints via fetch) before any node flips this to `true`.
    pub fn set_lazy_cert_distribution(&mut self, lazy: bool) {
        self.lazy_cert_distribution = lazy;
    }

    /// The lazy-cert-distribution policy currently in force, for the
    /// management API to report what an operator is about to change.
    pub fn lazy_cert_distribution(&self) -> bool {
        self.lazy_cert_distribution
    }

    /// The [`set_lazy_cert_distribution`](Self::set_lazy_cert_distribution)
    /// counterpart for a *runtime* override (the management API's
    /// `SetConfig`), rather than startup wiring: applies the new policy and
    /// additionally marks [`runtime_config_active`](Self::runtime_config_active),
    /// mirroring [`apply_runtime_trickle_config`](Self::apply_runtime_trickle_config).
    /// Kept distinct from the plain setter so startup wiring (from
    /// [`Config::lazy_cert_distribution`](crate::config::Config::lazy_cert_distribution))
    /// never spuriously marks the node as running a runtime override.
    pub fn apply_runtime_lazy_cert_distribution(&mut self, lazy: bool) {
        self.lazy_cert_distribution = lazy;
        self.runtime_config_active = true;
    }

    /// Whether this node is required to authenticate but has no membership
    /// cert installed yet — the "inert until authorized" state. This is a
    /// presence/bootstrap gate only: `require_auth && self.auth.is_none()`.
    /// Once any cert is installed via [`set_auth`], the router stays unlocked
    /// for good — even once that cert later passively expires. Re-locking on
    /// cert expiry is a deliberate deferred follow-up, not implemented here.
    /// While locked, the router must not process, forward, deliver, or
    /// originate any mesh traffic (see [`handle_frame_with_metrics`],
    /// [`poll`], [`handle_local`], [`handle_local_mcast`]); provisioning still
    /// works out-of-band over the management API. Surfaced to operators as
    /// `NodeInfo.auth_locked` over the management API and shown on the TUI
    /// overview pane.
    ///
    /// [`set_auth`]: CentralRouter::set_auth
    /// [`handle_frame_with_metrics`]: CentralRouter::handle_frame_with_metrics
    /// [`poll`]: CentralRouter::poll
    /// [`handle_local`]: CentralRouter::handle_local
    /// [`handle_local_mcast`]: CentralRouter::handle_local_mcast
    pub fn auth_locked(&self) -> bool {
        self.self_revoked() || (self.require_auth && self.auth.is_none())
    }

    /// Whether this node has been revoked from the mesh and is inert as a
    /// result.
    ///
    /// Distinct from [`auth_locked`](Self::auth_locked)'s other cause — "fail
    /// closed, never enrolled" — which reads to an operator as *provision me*
    /// and points at a remedy that does not apply here.
    pub fn self_revoked(&self) -> bool {
        self.self_revocation.is_some()
    }

    /// Whether the revocation this node is latched under cancels `cert`.
    ///
    /// `false` when the node is not revoked, and when the certificate was
    /// issued after the revocation instant — a re-admission. A caller about to
    /// install a certificate should ask this first: installing one the record
    /// still cancels leaves the node inert and reporting itself enrolled,
    /// which is the one state that lies to the operator.
    pub fn self_revocation_cancels(&self, cert: &wayfinder_auth::MembershipCert) -> bool {
        self.self_revocation.is_some_and(|r| {
            r.cancels_cert_for(&cert.node_mac, cert.not_before.get(), r.not_before.get())
        })
    }

    /// When the revocation this node is latched under stops being enforced
    /// (unix seconds), or `None` if it is not revoked.
    ///
    /// The only date a revoked node has: going inert drops the certificate
    /// whose expiry the security view would otherwise report, so without this
    /// there is nothing to tell an operator how long peers will keep dropping
    /// this MAC.
    pub fn self_revocation_not_after(&self) -> Option<u64> {
        self.self_revocation.map(|r| r.not_after.get())
    }

    /// Whether a revocation of this node is waiting for the host layer to
    /// collect — a shared-borrow precheck for
    /// [`take_self_revocation`](Self::take_self_revocation), which needs `&mut`.
    ///
    /// Exists so the driver's per-iteration check can be a *read* lock rather
    /// than a write one. Management reads are deliberately served off the
    /// driver loop through a shared read lock, and taking a write lock every
    /// iteration to ask a question whose answer is almost always "no" would
    /// stall them for nothing.
    pub fn self_revocation_pending(&self) -> bool {
        self.pending_self_revocation.is_some()
    }

    /// Take the revocation of this node for the host layer to persist and
    /// alarm on, if one has not been collected yet.
    pub fn take_self_revocation(&mut self) -> Option<wayfinder_auth::RevocationRecord> {
        self.pending_self_revocation.take()
    }

    /// Latch a revocation of this node that the host layer already knows about
    /// — the boot path, restoring a record persisted before a restart.
    ///
    /// The counterpart to [`take_self_revocation`](Self::take_self_revocation)
    /// and deliberately *not* its inverse: nothing is queued for reporting,
    /// because whoever restored this record is the layer that would have been
    /// told. Without this a restart would silently undo the revocation, which
    /// is the most ordinary way it could fail — an operator seeing a dead node
    /// restarts it.
    pub fn note_self_revoked(&mut self, record: wayfinder_auth::RevocationRecord) {
        self.self_revocation = Some(record);
        self.drop_auth();
    }

    /// Drop the auth state to go inert, keeping its revocation count and the
    /// node's nonce session.
    ///
    /// The session comes back to the router so a node re-enrolled over
    /// `SetAuth` after a revocation (the documented recovery) carries on its
    /// counter, rather than restarting it or proving nothing until it reboots
    /// (design 51 §4.3).
    fn drop_auth(&mut self) {
        if let Some(mut auth) = self.auth.take() {
            self.dropped_revocations_generation = auth.revocations_generation();
            self.nonce_session = auth.take_session();
        }
        self.forget_deliveries();
    }

    /// Seed the node's next-hop nonce session with this boot's entropy.
    ///
    /// Every shell that runs a real node calls this once at startup, whether
    /// or not auth is configured, and before or after restoring a stored
    /// credential: the two orders give the same state. Without it the node
    /// issues and answers no next-hop challenge and requests no renewal, since
    /// its nonces would repeat after every restart and an answer recorded in
    /// an earlier session would prove the neighbour again (wf-qnp6, design 51
    /// §4.2). It counts what it refused in
    /// [`challenges_refused_unseeded`](auth::OgmAuth::challenges_refused_unseeded).
    ///
    /// A second call is ignored, wherever the first session is held, so
    /// nothing can restart the counter under a new key mid-session. Its only
    /// callers are shells' startup paths, so a second call is a programming
    /// error in one function and is not counted.
    pub fn seed_session(&mut self, entropy: wayfinder_auth::SessionEntropy) {
        match self.auth.as_mut() {
            Some(auth) if !auth.has_session() => auth.seed_session(entropy),
            None if self.nonce_session.is_none() => {
                self.nonce_session = Some(auth::NonceSession::new(entropy));
            }
            _ => debug!("nonce session already seeded; ignoring a second seed"),
        }
    }

    /// Whether this node holds a nonce session, in the router or in its
    /// installed auth state. `false` means it can prove no neighbour: a shell
    /// that never called [`seed_session`](Self::seed_session).
    pub fn nonce_session_seeded(&self) -> bool {
        self.nonce_session.is_some() || self.auth.as_ref().is_some_and(auth::OgmAuth::has_session)
    }

    /// Check that the nonce session is in at most one place: the router holds
    /// it only while no auth state is installed (design 51 §4.2).
    #[cfg(test)]
    pub(crate) fn assert_session_invariant(&self) {
        assert!(
            !(self.auth.is_some() && self.nonce_session.is_some()),
            "the router holds a nonce session while an auth state is installed"
        );
    }

    /// Act on a latched self-revocation, if one is now in force: drop this
    /// node's whole auth state and go inert.
    ///
    /// Returns whether it fired, because one caller — the frame path — must
    /// stop processing the frame that carried it. Everything the certificate
    /// and anchor underwrote is dropped together: cached neighbour keys, the
    /// replay counters, and every learned route, which was selected under a
    /// membership this node no longer holds.
    fn apply_self_revocation(&mut self) -> bool {
        let Some(record) = self.auth.as_mut().and_then(OgmAuth::take_self_revoked) else {
            return false;
        };
        error!("this node's mesh membership has been revoked; going inert until re-enrolled");
        self.drop_auth();
        self.self_revocation = Some(record);
        self.pending_self_revocation = Some(record);
        self.refloods.clear();
        self.batman.reset();
        self.ident_table.clear();
        self.link_quality.clear();
        true
    }

    /// Ingest a signed revocation (the operator/management-API entry point for
    /// an emergency purge), returning whether it was newly recorded.  On a new
    /// record the engine's Trickle timers are reset so the carrying OGM floods
    /// promptly at `i_min` instead of waiting out the backed-off emission
    /// interval.  A no-op returning `false` when auth is disabled.
    pub fn ingest_revocation(
        &mut self,
        record: &wayfinder_auth::RevocationRecord,
        now: core::time::Duration,
    ) -> bool {
        let Some(auth) = self.auth.as_mut() else {
            return false;
        };
        let newly = auth.ingest_revocation(record);
        if self.apply_self_revocation() {
            return false;
        }
        // Re-borrowed: `apply_self_revocation` needed `self` mutably, and on
        // the path that did not fire the auth state is still there.
        let Some(auth) = self.auth.as_mut() else {
            return newly;
        };
        if auth.take_trickle_reset_hint() {
            info!(
                "ingested revocation; resetting timers, revoking originators, and purging stale OGMs"
            );
            self.batman.reset_ogm_timers(now);
            self.purge_revoked(now);
        }
        newly
    }

    /// Tear down the routing state of every node a held revocation shuns.
    fn purge_revoked(&mut self, now: core::time::Duration) {
        let Some(auth) = self.auth.as_ref() else {
            return;
        };
        self.batman.revoke_originators(auth.macs_to_purge());
        self.batman.purge_stale(now);
        // And the shunned node's link-quality rows with them. The periodic
        // tick prunes on the same predicate, but a management read landing
        // between the two would still show the node an operator was just told
        // is gone — which is exactly what it looked like from the dashboard.
        // By the shun rather than by the routing table: a new neighbour whose
        // OGM brought the revocation is measured already and not yet routed.
        self.link_quality
            .retain_live(|neighbor| !auth.is_shunned(neighbor));
    }

    /// Give back revocation records this node stored before a restart, and
    /// return how many were taken. Each is verified against the current trust
    /// anchor as [`ingest_revocation`](Self::ingest_revocation) does, under
    /// whatever clock posture the node has: a node with no clock enforces them
    /// all. A restore is not a new purge, so it resets no Trickle timer and
    /// each record gets only a small flood budget (design 03 §3.1.2).
    ///
    /// Takes nothing, returning 0, when auth is disabled: there is no anchor to
    /// verify against. Offer the records again once
    /// [`take_revocation_restore_needed`](Self::take_revocation_restore_needed)
    /// says auth has been installed.
    pub fn restore_revocations<'a>(
        &mut self,
        records: impl IntoIterator<Item = &'a wayfinder_auth::RevocationRecord>,
        now: core::time::Duration,
    ) -> usize {
        let Some(auth) = self.auth.as_mut() else {
            return 0;
        };
        let mut restored = 0;
        for record in records {
            restored += usize::from(auth.restore_revocation(record));
        }
        // A stored list never names this node, but the medium is not trusted to
        // keep to that, and a record that does must act as it would on arrival.
        if !self.apply_self_revocation() && restored > 0 {
            self.purge_revoked(now);
        }
        restored
    }

    /// Take and clear the "restore needed" flag: `true` if
    /// [`set_auth`](Self::set_auth) has installed auth on a router that had
    /// none since the last call. A shell with a stored revocation list answers
    /// it with [`restore_revocations`](Self::restore_revocations), and does so
    /// before it saves the router's list again.
    pub fn take_revocation_restore_needed(&mut self) -> bool {
        core::mem::take(&mut self.revocation_restore_needed)
    }
    /// Process a received link-layer frame without any physical-layer
    /// metrics — equivalent to calling [`handle_frame_with_metrics`] with
    /// [`LinkMetrics::default`].  Useful for tests and for links that
    /// cannot report per-frame signal information.
    ///
    /// [`handle_frame_with_metrics`]: CentralRouter::handle_frame_with_metrics
    pub fn handle_frame<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        tx_buf: &'tx mut [u8],
        out: &mut dyn FrameSink,
    ) -> RxOutcome<'rx, 'tx> {
        self.handle_frame_with_metrics(now, iface_idx, frame, LinkMetrics::default(), tx_buf, out)
    }

    /// Process a received link-layer frame, folding the radio's
    /// physical-layer metrics for `frame.src` into the per-(neighbor,
    /// interface) link-quality table.  The egress decision for that
    /// neighbor will be biased toward whichever interface accumulates the
    /// highest smoothed quality.
    ///
    /// Returns an [`RxOutcome`]: any frame to (re)transmit onto the mesh and
    /// any inner payload to deliver to the local host. Returns an empty
    /// `RxOutcome` immediately — before any link-quality/throughput
    /// accounting or protocol demux — when [`auth_locked`].
    ///
    /// A frame whose *link source* is currently shunned by a revocation this
    /// node holds ([`OgmAuth::is_shunned`]) contributes no link-quality sample
    /// and no rx throughput either, and is dropped outright unless it is auth
    /// control traffic (an OGM, or the `CertReq`/`CertReply` that resolves
    /// one). That exception is load-bearing rather than lenient: a node the
    /// authority re-admitted carries its new certificate only inside those, and
    /// caching it is the one thing that clears the shun.
    ///
    /// A frame whose link source is this node's own address is dropped after
    /// its throughput is counted, whatever it carries: no neighbor sent it.
    ///
    /// [`auth_locked`]: CentralRouter::auth_locked
    /// [`OgmAuth::is_shunned`]: crate::auth::OgmAuth::is_shunned
    pub fn handle_frame_with_metrics<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        metrics: LinkMetrics,
        tx_buf: &'tx mut [u8],
        out: &mut dyn FrameSink,
    ) -> RxOutcome<'rx, 'tx> {
        let src = frame.src;
        let dst = frame.dst;
        let protocol = frame.protocol.get();
        let span = tracing::trace_span!(
            "handle_frame",
            iface_idx,
            ?src,
            ?dst,
            protocol = %format_args!("0x{protocol:04x}"),
        );
        let _enter = span.enter();
        trace!(payload_len = frame.payload.len(), "rx frame");

        // Fail closed: `require_auth` is set and no valid membership cert is
        // installed yet, so this node must be fully inert on the mesh — drop
        // before any demux, routing-table update, or local delivery.
        // Provisioning (enroll/set-auth) happens out-of-band over the
        // management API and is unaffected.
        if self.auth_locked() {
            trace_drop("auth locked (no membership cert)");
            return RxOutcome::empty();
        }

        tx_buf.fill(0);

        // The frame's BATMAN sub-type, decoded once for every gate and demux
        // below.  `None` is a non-BATMAN protocol, an empty payload, or a
        // sub-type this build does not know. The engine drops all three.
        let packet_type = if protocol == DEFAULT_BATMAN_ETHER_TYPE {
            frame
                .payload
                .first()
                .copied()
                .and_then(BatmanPacketType::from_u8)
        } else {
            None
        };

        // Whether the link-layer sender is shunned by a revocation this node
        // holds.  A *link-source* check, not an originator one: it therefore
        // covers frames a revoked node relays as well as ones it originates.
        //
        // It overlaps `strip_directed`'s pairwise check (see the demux below)
        // without being redundant with it. That check already stops a revoked
        // node's *directed* frames, because ingesting a revocation evicts the
        // pairwise key it would have to tag with. This one additionally
        // reaches the frames no pairwise tag can cover — broadcasts — which is
        // the class a revoked node on a shared segment actually floods.
        let shunned = self.auth.as_ref().is_some_and(|auth| auth.is_shunned(src));
        // Our own frame, heard back on another interface of the same segment,
        // or a forgery. Dropped below, once the wire is accounted.
        let own = src == self.self_ident();

        // 0. Update the link-quality table for the sender, keyed on the
        //    interface this frame arrived on.  Done before any further
        //    processing so even frames that the upper layers drop still
        //    contribute their signal information. (This no longer holds when
        //    `auth_locked()`: the fail-closed gate above already returned
        //    before this step runs.)
        //
        //    A shunned sender is the other exception, and the reason this
        //    ticket existed: accounting here is pre-auth, so a revoked node
        //    that was still transmitting re-created its link-quality row on
        //    every frame, faster than the periodic prune could remove it. It
        //    also kept biasing `best_interface_among`, which reads this table —
        //    a node the operator has ejected must not steer egress.
        //
        //    Narrower than "any sender the routing table does not know", which
        //    would state the same invariant `retain_live` enforces on the tick
        //    and would subsume revocation — but cannot be applied here. This
        //    measurement feeds `local_quality` *for the frame in flight*, so a
        //    new neighbor's first OGM would carry no clamp and could advertise
        //    a TQ the link does not support (`measured_poor_link_clamps_tq`),
        //    repeatably, by going quiet until its entry expired. Measuring
        //    before the demux is what makes the clamp bite on the frame being
        //    clamped; a shunned sender is exempt only because its frames are
        //    dropped below anyway, so there is no clamp left to preserve.
        if !shunned && !own {
            let quality = normalize_quality(&metrics);
            let now_ms = Millis::from_duration(now);
            // The configured speeds even with auth on, unlike
            // `interface_toward`: which row is dropped decides no route.
            let (speeds, timers) = (&self.link_speeds, &self.batman.ogm_timers);
            let link = |i| {
                Some(EgressLink {
                    speed: speeds.get(i).copied().unwrap_or_default(),
                    i_max_ms: i_max_ms(timers.get(i)),
                })
            };
            let full = self
                .link_quality
                .observe(now_ms, frame.src, iface_idx, quality, link);
            if packet_type == Some(BatmanPacketType::Keepalive) {
                self.link_quality
                    .note_keepalive(now_ms, frame.src, iface_idx);
            }
            if full {
                // `Info`, since anyone in range can cause it.
                load::report_full_table(Severity::Info, "link_quality");
            }
        }

        // 0b. Account the frame against this interface's ingress rate before
        //     any demux, so even frames the upper layers drop still register as
        //     received throughput on the wire. Deliberately *not* gated by the
        //     shun: this measures the wire, and a revoked node that will not
        //     stop transmitting is precisely when an operator needs the
        //     interface's real load. Excluding it would make the one metric
        //     that could explain a saturated link read zero.
        self.record_rx(iface_idx, link_frame_wire_len(frame.payload.len()), now);
        if own {
            trace_drop("frame from our own address");
            return RxOutcome::empty();
        }
        // A shunned sender is silenced for everything but the auth control
        // plane, which is deliberately still admitted.  A node the authority
        // re-admitted carries its new certificate only inside an OGM (resolved,
        // under lazy distribution, by a CertReq/CertReply exchange), and
        // caching that certificate is the *only* thing that clears the shun —
        // so dropping those first would lock a re-admitted node out until the
        // record passively expired, undoing revoking by invalidity date rather
        // than by MAC forever.  Nothing is admitted by being let through here:
        // `verify_ogm` still judges the certificate against the record, and
        // one issued before it is still rejected.
        if shunned
            && !matches!(
                packet_type,
                Some(BatmanPacketType::Ogm)
                    | Some(BatmanPacketType::CertReq)
                    | Some(BatmanPacketType::CertReply)
            )
        {
            trace_drop("revoked sender");
            return RxOutcome::empty();
        }

        // 1. Add a record to the identifier table
        self.ident_table.add_record(iface_idx, frame.dst);
        // 2. Demux by Protocol ID
        match protocol {
            DEFAULT_BATMAN_ETHER_TYPE => {
                self.handle_batman_frame(now, iface_idx, frame, packet_type, tx_buf, out)
            }
            0x88B5 => {
                trace!("rx experimental protocol frame");
                // Dynamically route to a completely separate experimental protocol context
                RxOutcome::empty()
            }
            _ => {
                trace!(protocol = %format_args!("0x{protocol:04x}"), "drop: unknown protocol");
                RxOutcome::empty()
            }
        }
    }

    /// The BATMAN half of [`handle_frame_with_metrics`], after the gates and
    /// accounting every protocol shares. In order: the receive gates
    /// (overheard, per-link), authentication, the engine, and what its verdict
    /// asks for. `packet_type` is the sub-type the caller already decoded.
    ///
    /// [`handle_frame_with_metrics`]: CentralRouter::handle_frame_with_metrics
    fn handle_batman_frame<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        packet_type: Option<BatmanPacketType>,
        tx_buf: &'tx mut [u8],
        out: &mut dyn FrameSink,
    ) -> RxOutcome<'rx, 'tx> {
        let dst = frame.dst;
        // The smoothed link quality to this neighbor, used to clamp any OGM's
        // advertised TQ so a node can't claim a path better than the link we
        // measure to it.  `quality_for` yields `None` for a link that has never
        // carried a measurement — metric-less transports (UDP/Unix/raw L2)
        // never do — and `None` means *no clamp*, since clamping by a link we
        // cannot measure would wrongly zero every TQ through it.
        let local_quality = self.link_quality.quality_for(frame.src, iface_idx);

        // An overheard frame, not a received one. A shared medium (a
        // LoRa module at its broadcast address, BLE advertising) hands
        // up every frame in range whatever its link `dst`, so a unicast
        // naming another hop reaches this node too. Acting on it is a
        // storm, not redundancy: relaying re-transmits on the same
        // segment, every other member overhears that copy as well, and
        // the frame multiplies until its TTL runs out. The link-quality
        // and rx accounting above has already taken what an overheard
        // frame is good for.
        //
        // An authenticated mesh drops these a layer up
        // (`strip_directed`, "directed frame addressed to another
        // hop"); this is the same rule for an open one.
        //
        // Exempt: the sub-types meant for every node that hears them —
        // OGMs and broadcasts (which re-flood under the engine's seqno
        // high-water mark) and keep-alives (single-hop) — whose link
        // `dst` carries no meaning to honour.
        let exempt = matches!(
            packet_type,
            Some(BatmanPacketType::Ogm)
                | Some(BatmanPacketType::Keepalive)
                | Some(BatmanPacketType::Bcast)
        );
        if !exempt && !dst.is_multicast() && dst != self.batman.self_ident {
            trace_drop("unicast addressed to another hop");
            return RxOutcome::empty();
        }

        // Per-link receive gating: drop a traffic class this link is
        // configured not to accept before it can touch the routing
        // tables, be delivered, or generate a re-flood.  The rx-rate
        // and link-quality above already counted the frame as observed
        // on the wire, matching how other upper-layer drops behave.
        // Cert-control packets (CertReq/CertReply) fall through the
        // arms below and are never gated here — the auth control plane
        // must keep flowing regardless of data/routing gates.
        let features = self.link_features(iface_idx);
        match packet_type {
            Some(BatmanPacketType::Ogm) if !features.rx_ogm => {
                trace_drop("rx_ogm disabled on this link");
                // Nothing is learned, but the sender may still need to
                // hear that it reaches us (design 30 §3.3).
                return RxOutcome {
                    forward: self.ogm_echo(frame, tx_buf.into()),
                    deliver_local: None,
                    pin_egress_iface: None,
                };
            }
            Some(BatmanPacketType::Bcast)
            | Some(BatmanPacketType::Unicast)
            | Some(BatmanPacketType::UnicastTracked)
            | Some(BatmanPacketType::UnicastTrackedOpen)
            | Some(BatmanPacketType::DeliveryReport)
            | Some(BatmanPacketType::DeliveryReportOpen)
            | Some(BatmanPacketType::Mcast)
            // A reachability probe is gated here for the same reason
            // `link_may_tx` gates it on the way out: it exists to prove
            // the data path, so on a link that carries no data it
            // proves nothing. Gating only one direction would be worse
            // than gating neither — a node would answer probes on a
            // link it will not carry data over, reporting a path that
            // does not exist.
            | Some(BatmanPacketType::EchoRequest)
            | Some(BatmanPacketType::EchoReply)
                if !features.rx_data =>
            {
                trace_drop("rx_data disabled on this link");
                return RxOutcome::empty();
            }
            _ => {}
        }

        match self.authenticate_inbound(iface_idx, frame, packet_type) {
            auth::OgmVerdict::Verified => {}
            auth::OgmVerdict::Rejected => return RxOutcome::empty(),
            auth::OgmVerdict::NeedCert { orig, fp } => {
                // We have no route to `orig` yet — `verify_ogm` gates before
                // the engine sees this OGM, so nothing installed one. Seed
                // the first hop with the OGM's actual link source
                // (`frame.src`), which by construction has a route to `orig`
                // (it just relayed/originated this OGM). This copy is dropped
                // either way; the next emission after the fetch resolves
                // verifies normally.
                return RxOutcome {
                    forward: self.auth.as_mut().and_then(|auth| {
                        auth.build_cert_req_frame(now, orig, fp, frame.src, tx_buf)
                    }),
                    deliver_local: None,
                    pin_egress_iface: None,
                };
            }
        }

        // Next-hop proof is terminal: neither sub-type reaches the engine.
        if let Some(
            proof @ (BatmanPacketType::NextHopChallenge | BatmanPacketType::NextHopResponse),
        ) = packet_type
        {
            return self.handle_next_hop_proof(now, iface_idx, frame, proof, tx_buf);
        }

        // Design 73 §4's question and vouch are terminal too.
        if let Some(kind @ (BatmanPacketType::RouteQuestion | BatmanPacketType::RouteVouch)) =
            packet_type
        {
            return self.handle_route_query(now, iface_idx, frame, kind, tx_buf);
        }

        if self.settle_auth_changes(now) {
            return RxOutcome::empty();
        }

        // A link we send no OGMs on can never bring an echo back.
        if packet_type == Some(BatmanPacketType::Ogm) && !features.tx_ogm {
            self.batman.note_exempt(frame.src, iface_idx);
        }

        let mut reply: LinkFrameDataMut<'_> = tx_buf.into();

        // BATMAN-adv Protocol ID
        let action = self
            .batman
            .handle_rx(now, frame, local_quality, &mut reply, out);
        self.report_full_table();
        if packet_type == Some(BatmanPacketType::Ogm) {
            self.mark_failing_paths(now, &frame.payload);
        }
        trace!(
            reply_dst = ?reply.dst,
            reply_protocol = %format_args!("0x{:04x}", reply.protocol),
            "post-action reply"
        );
        match action {
            RoutingAction::Consumed => {
                self.finish_consumed(now, iface_idx, frame, packet_type, reply)
            }
            RoutingAction::DeliverLocal => {
                self.finish_local_delivery(now, frame, packet_type, reply)
            }
            RoutingAction::DeliverLocalAndForward(_next) => Self::deliver_and_reflood(frame, reply),
        }
    }

    /// Control-plane authentication of a received BATMAN frame, ahead of the
    /// engine: an OGM or keep-alive that does not verify is `Rejected`, and an
    /// OGM naming a certificate this node does not hold is `NeedCert`. Every
    /// other sub-type, and every frame with auth off, is `Verified`.
    ///
    /// The verdict borrows nothing on purpose. Building the `CertReq` here
    /// would tie `tx_buf` to it, and the accept path needs that buffer for the
    /// engine's reply.
    ///
    /// Inlined for the stack, not for speed. Certificate verification runs under
    /// this call on the deepest part of the receive path, and a frame of its own
    /// cost the WL55 760 bytes there. Re-measure before removing this.
    #[inline(always)]
    fn authenticate_inbound(
        &mut self,
        iface_idx: usize,
        frame: &LinkFrame,
        packet_type: Option<BatmanPacketType>,
    ) -> auth::OgmVerdict {
        let Some(auth) = self.auth.as_mut() else {
            return auth::OgmVerdict::Verified;
        };
        // Opt-in control-plane segregation: when auth is enabled, an OGM
        // that does not verify against our trust anchor is dropped before
        // it can touch the routing table.  Only OGMs are gated *here*,
        // and only because this is the layer that can gate them.
        //
        // The data plane is gated a layer up rather than not at all:
        // `strip_directed` (`wayfinder-driver-core`) verifies a pairwise
        // tag on every *directed* frame — unicast and mcast — before
        // this function is reached, on every driver shell, and drops
        // one that fails.
        // `docs/design/implemented/09-mesh-auth-gaps.md` §4 has the
        // detail; it is a receiver-bound authenticator with a monotonic
        // per-neighbour counter, so an outsider holding no pairwise key
        // cannot produce or replay one.
        //
        // What genuinely has no authenticator is **broadcast**, which
        // `strip_directed` exempts by construction: a pairwise tag is
        // by definition not one-to-many, exactly as an OGM's signature
        // is. Say "broadcast", then, and not "the data plane" — this
        // comment used to claim BCAST/UNICAST/MCAST alike were
        // unauthenticated, which was true when written and has since
        // been copied into two tickets and a merge request as though
        // it still were.
        if packet_type == Some(BatmanPacketType::Ogm) {
            let verdict = auth.verify_ogm_from(frame.src, &frame.payload);
            if verdict == auth::OgmVerdict::Verified {
                let i_max = i_max_ms(self.batman.ogm_timers.get(iface_idx));
                let i_max = core::time::Duration::from_millis(i_max.into());
                auth.note_neighbor_hash(frame.src, iface_idx, i_max, &frame.payload);
            }
            return verdict;
        }
        // Opt-in control-plane segregation for keep-alives too: when
        // auth is enabled, a keep-alive whose signature does not
        // verify against the sender's cached cert (from a previously
        // verified OGM) is dropped before it can touch the engine's
        // liveness table. Without this, an unauthenticated keep-alive
        // let any on-link party bias route selection away from a
        // spoofed victim neighbor without holding a membership cert —
        // the same segregation guarantee OGMs already get.
        if packet_type == Some(BatmanPacketType::Keepalive)
            && !auth.verify_keepalive(frame.src, &frame.payload)
        {
            return auth::OgmVerdict::Rejected;
        }
        auth::OgmVerdict::Verified
    }

    /// A `NextHopChallenge` or `NextHopResponse` (`packet_type` says which):
    /// answered or credited here, never routed or re-flooded.
    fn handle_next_hop_proof<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        packet_type: BatmanPacketType,
        tx_buf: &'tx mut [u8],
    ) -> RxOutcome<'rx, 'tx> {
        // Next-hop proof. Both sub-types are terminal: a challenge is
        // answered right here, a response is consumed here, and neither
        // ever reaches the engine or the wider mesh — they are
        // link-local by construction.
        //
        // Both are also point-to-point: a challenger unicasts to the
        // candidate and the candidate unicasts the answer back, so a
        // destination that is not this node is malformed by
        // construction. Checking it is defense in depth, not tidiness.
        // The primary check is now
        // `wayfinder_driver_core::required_proof`: a proof
        // sub-type is directed, so an outsider's forgery needs a valid
        // pairwise trailer whatever link dst it wears, and is dropped
        // before it ever reaches here. This guard is an independent
        // second check on the same property, keyed on a *different*
        // field, so a regression in that sub-type table cannot silently
        // reopen the reflection primitive on its own.
        //
        // Since design 09 §8.12 the layer above checks the address as
        // well — `strip_directed` drops any directed frame whose link
        // `dst` names a third party — so this guard is now the *third*
        // gate rather than the second. It stays for the same reason it
        // arrived: it is keyed on `self_ident` where the other two are
        // keyed on a sub-type table and on "is this address mine or a
        // group", and a proof frame under a *group* dst still reaches
        // here for it to refuse.
        //
        // It is also the cheap early-out. Note it is not what protects
        // an auth-*off* mesh: with no `auth`, both paths below are
        // already inert — `answer_challenge` is never reached through
        // `Option::and_then`, and `verify_challenge_response` through
        // `is_some_and` credits nothing — so there is no reflection
        // primitive to stop there in the first place.
        if frame.dst != self.batman.self_ident {
            trace!(
                src = ?frame.src,
                dst = ?frame.dst,
                "drop: next-hop proof frame not addressed to this node"
            );
            return RxOutcome::empty();
        }
        if packet_type == BatmanPacketType::NextHopChallenge {
            // The answer goes out pinned, which dispatch does not re-gate, so
            // the link's gate is read here (wf-69ls).
            if !self.link_may_tx(
                iface_idx,
                Some(BatmanPacketType::NextHopResponse),
                Classified::CONTROL,
            ) {
                trace!(src = ?frame.src, "drop: next-hop challenge on a link we answer none on");
                return RxOutcome::empty();
            }
            let body = Self::inner_body(&frame.payload);
            return RxOutcome {
                forward: self
                    .auth
                    .as_mut()
                    .and_then(|auth| auth.answer_challenge_frame(frame.src, body, tx_buf)),
                deliver_local: None,
                // Link-local by construction: the answer must go
                // straight back out the interface this challenge
                // arrived on, never resolved through routing state.
                pin_egress_iface: Some(iface_idx),
            };
        }
        let body = Self::inner_body(&frame.payload);
        // Verifying is the auth module's; *crediting* the proof is
        // the engine's, and this is the seam between them. The
        // module never touches the proof table, so it can never
        // install a route on its own.
        if let Some(auth) = self.auth.as_mut()
            && auth.verify_challenge_response(frame.src, body)
        {
            debug!(neighbor = ?frame.src, "auth: next hop proved itself");
            // One that is not delivering still proves itself, and the engine
            // then prefers any other way.
            let refused = auth.is_quarantined(frame.src);
            self.batman.note_proven(now, frame.src, iface_idx);
            self.batman.note_refused(now, frame.src, refused);
        }
        RxOutcome::empty()
    }

    /// A `RouteQuestion` or `RouteVouch` (`kind` says which), design 73 §4:
    /// answered or credited here, never routed. Its pairwise tag was checked
    /// in `strip_directed`, so `frame.src` sent it and it is not a replay.
    ///
    /// Inert with auth off: a question is asked only where proof is required,
    /// and an untagged vouch from an open mesh proves nothing.
    fn handle_route_query<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        kind: BatmanPacketType,
        tx_buf: &'tx mut [u8],
    ) -> RxOutcome<'rx, 'tx> {
        if self.auth.is_none() || frame.dst != self.batman.self_ident {
            trace!(src = ?frame.src, dst = ?frame.dst, "drop: route query not for this node");
            return RxOutcome::empty();
        }
        let Some(query) = auth::route_vouch::parse(frame.src, &frame.payload) else {
            trace!(src = ?frame.src, len = frame.payload.len(), "drop: malformed route query");
            return RxOutcome::empty();
        };
        if kind == BatmanPacketType::RouteVouch {
            self.batman
                .note_route_vouch(now, query.neighbor, query.destination, query.seqno);
            return RxOutcome::empty();
        }
        // The vouch goes out pinned, which dispatch does not re-gate.
        if !self.link_may_tx(
            iface_idx,
            Some(BatmanPacketType::RouteVouch),
            Classified::CONTROL,
        ) || !self.batman.vouches(now, query.neighbor, query.destination)
        {
            trace!(src = ?frame.src, dest = ?query.destination, "route question not vouched for");
            return RxOutcome::empty();
        }
        RxOutcome {
            forward: auth::route_vouch::build(
                BatmanPacketType::RouteVouch,
                frame.src,
                &query,
                tx_buf,
            ),
            deliver_local: None,
            // Link-local: back out the interface the question came in on.
            pin_egress_iface: Some(iface_idx),
        }
    }

    /// The next route question due (design 73 §4), and the interface to send
    /// it on: the one its neighbour last proved itself on. Call in a loop until
    /// `None`; each question is taken whether or not it can be sent, so the
    /// loop ends. A question with nowhere to go is not asked, and the mark it
    /// was about stays believed, as before step 2.
    pub fn poll_route_question<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<(usize, LinkFrameData<'tx>)> {
        if self.auth.is_none() || self.auth_locked() {
            return None;
        }
        let (question, iface) = loop {
            let question = self.batman.take_route_question()?;
            let Some(iface) = self.batman.proven_interface(now, question.neighbor) else {
                continue;
            };
            if self.link_may_tx(
                iface,
                Some(BatmanPacketType::RouteQuestion),
                Classified::CONTROL,
            ) {
                break (question, iface);
            }
        };
        debug!(neighbor = ?question.neighbor, dest = ?question.destination, seqno = question.seqno, "asking a neighbour whether it gave a route up");
        let frame = auth::route_vouch::build(
            BatmanPacketType::RouteQuestion,
            question.neighbor,
            &question,
            tx_buf,
        )?;
        Some((iface, frame))
    }

    /// Acts on whatever verifying the frame in hand folded into the auth
    /// state, before the engine sees that frame. Returns `true` when this node
    /// has just been revoked and the frame must go no further.
    fn settle_auth_changes(&mut self, now: Duration) -> bool {
        // If verifying that OGM folded in a revocation of *this* node,
        // act on it and stop: the auth state it was verified against
        // is gone, and letting the frame reach `batman.handle_rx`
        // would install a route from — and possibly re-flood —
        // one more OGM after this node is supposed to be inert.
        if self.apply_self_revocation() {
            return true;
        }

        // If verifying that OGM folded in a *new* revocation, snap the
        // Trickle timers to i_min so this node re-floods the purge
        // promptly rather than at its backed-off emission interval.
        if let Some(auth) = self.auth.as_mut()
            && auth.take_trickle_reset_hint()
        {
            self.batman.reset_ogm_timers(now);
            self.purge_revoked(now);
        }
        false
    }

    /// The outcome of a frame the engine consumed: the OGM re-flood or other
    /// reply it wrote into `reply`, or failing that a pending `CertReply` this
    /// OGM's arrival can carry.
    fn finish_consumed<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        packet_type: Option<BatmanPacketType>,
        mut reply: LinkFrameDataMut<'tx>,
    ) -> RxOutcome<'rx, 'tx> {
        // Trim the payload so trailing zeros from the
        // scratchpad buffer are not forwarded on the wire. An
        // OGM states its own length and is trimmed to that;
        // every other reply is the incoming packet with a
        // decremented TTL, so the incoming size is the right
        // bound for those.
        let forward = if reply.protocol != 0 {
            // An OGM states its own length exactly (fixed
            // header + `tvlv_len`), and a forwarded one is
            // deliberately *not* the size of the frame that
            // prompted it: the relay rewrites the TVLV
            // region, adding its own `RouteVia` stamp and
            // dropping the previous hop's. Sizing it from
            // the incoming frame — correct for every other
            // forward, where the reply is the same packet
            // with a decremented TTL — would silently
            // truncate exactly those trailing bytes, and
            // the loop guard that stamp exists for would
            // then never fire.
            let len = reply_ogm_wire_len(&reply)
                .unwrap_or_else(|| frame.payload.len().min(reply.payload.len()));
            let payload = &reply.payload[..len];
            if packet_type == Some(BatmanPacketType::Ogm)
                && self.pace_reflood(now, iface_idx, frame, payload)
            {
                None
            } else {
                if packet_type == Some(BatmanPacketType::Ogm) {
                    self.batman.note_reflooded(now, payload);
                }
                Some(LinkFrameData {
                    dst: reply.dst,
                    protocol: reply.protocol,
                    payload,
                })
            }
        } else if packet_type == Some(BatmanPacketType::Ogm)
            && let Ok((ogm, _)) = batman::wire::BatmanOgmPacket::ref_from_prefix(&frame.payload)
            && let Some(auth) = self.auth.as_mut()
        {
            // This OGM itself needed no re-flood (the common
            // case), leaving the forward slot free.
            // Opportunistically flush a pending `CertReply`
            // for its originator, now that verifying it
            // (re)confirms a route back to them (design doc
            // §3.3/§5.4). A genuine re-flood always wins the
            // slot; a skipped flush here is not a
            // correctness issue — the requester's own retry
            // (`OgmAuth::build_cert_request`) is the
            // backstop.
            auth.flush_pending_cert_reply(now, &self.batman, ogm.orig, &mut reply)
                .map(|(next, total)| LinkFrameData {
                    dst: next,
                    protocol: ETH_P_BATMAN,
                    payload: &reply.payload[..total],
                })
        } else {
            None
        };
        RxOutcome {
            forward,
            deliver_local: None,
            pin_egress_iface: None,
        }
    }

    /// A frame that terminates at this node: credential control goes to the
    /// auth state, reachability probes to the ping machinery, and anything
    /// else is handed up to the local host.
    fn finish_local_delivery<'rx, 'tx>(
        &mut self,
        now: Duration,
        frame: &'rx LinkFrame,
        packet_type: Option<BatmanPacketType>,
        mut reply: LinkFrameDataMut<'tx>,
    ) -> RxOutcome<'rx, 'tx> {
        match packet_type {
            // The credential-control sub-types terminate in this
            // node's own auth state, never on the host device, so
            // each is one call into the module that owns that
            // state. What a delivered `RenewReply` (or `RenewReq`,
            // or `CertReply`) *means* is decided there — see
            // `auth/renewal.rs` and `auth/distribution.rs`.
            Some(BatmanPacketType::RenewReply) => {
                if let Some(auth) = self.auth.as_mut() {
                    auth.ingest_renew_reply(Self::inner_body(&frame.payload));
                }
                RxOutcome::empty()
            }
            Some(BatmanPacketType::RenewReq) => {
                if let Some(auth) = self.auth.as_mut() {
                    auth.handle_renew_req(Self::inner_body(&frame.payload));
                }
                RxOutcome::empty()
            }
            Some(BatmanPacketType::CertReply) => {
                if let Some(auth) = self.auth.as_mut() {
                    auth.ingest_cert_reply(Self::inner_body(&frame.payload));
                }
                RxOutcome::empty()
            }
            // The one credential-control sub-type whose answer is
            // built on the spot rather than on a later poll: the
            // reply is this node's own certificate, so nothing has
            // to be asked of anybody. Compare `RenewReq` above,
            // whose answer only the certificate authority can give.
            Some(BatmanPacketType::CertReq) => {
                let Some(auth) = self.auth.as_mut() else {
                    return RxOutcome::empty();
                };
                match auth.answer_cert_request(
                    now,
                    &self.batman,
                    Self::inner_body(&frame.payload),
                    &mut reply,
                ) {
                    Some((next, total)) => RxOutcome {
                        forward: Some(LinkFrameData {
                            dst: next,
                            protocol: ETH_P_BATMAN,
                            payload: &reply.payload[..total],
                        }),
                        deliver_local: None,
                        pin_egress_iface: None,
                    },
                    None => RxOutcome::empty(),
                }
            }
            // The router's own, never the host's.
            Some(
                kind @ (BatmanPacketType::DeliveryReport | BatmanPacketType::DeliveryReportOpen),
            ) => {
                self.ingest_delivery_report(now, kind, &frame.payload);
                RxOutcome::empty()
            }
            Some(BatmanPacketType::EchoRequest) => self.answer_echo_request(now, frame, reply),
            Some(BatmanPacketType::EchoReply) => {
                self.record_echo_reply(now, frame);
                RxOutcome::empty()
            }
            _ => {
                // Counted or not, tracked data is delivered.
                self.count_tracked_data(now, packet_type, &frame.payload);
                // Hand the inner frame up to the local host, stripping
                // the BATMAN header that carried it here.
                RxOutcome {
                    forward: None,
                    deliver_local: frame.payload.get(Self::inner_offset(&frame.payload)..),
                    pin_egress_iface: None,
                }
            }
        }
    }

    /// Build the `EchoReply` answering a peer's reachability probe.
    fn answer_echo_request<'rx, 'tx>(
        &mut self,
        now: Duration,
        frame: &'rx LinkFrame,
        reply: LinkFrameDataMut<'tx>,
    ) -> RxOutcome<'rx, 'tx> {
        // A peer is asking whether it can reach us.
        // Terminates here — never the host TAP: the answer
        // is a frame, not data for an application.
        //
        // Answering keeps no state at all, which is what
        // makes every node pingable rather than only the
        // ones running a session of their own. The reply
        // carries the request's own numbers back: `seqno`
        // so the pinger can match it, and the request's
        // `hops` frozen into `req_hops` so the pinger
        // learns the *forward* path length even though the
        // reply finds its own way home — which on an
        // asymmetric mesh is a different length.
        let Ok((req, pad)) = BatmanEchoPacket::read_from_prefix(&frame.payload) else {
            trace_drop("malformed echo request");
            return RxOutcome::empty();
        };

        let hdr_len = core::mem::size_of::<BatmanEchoPacket>();
        // Echo at most what a conforming probe may carry.
        // `MAX_PING_PAYLOAD` bounds what *this* node emits;
        // without the same bound here a stranger's request
        // sets the size of a frame we put on the air, and
        // `orig` — which decides who receives it — is
        // theirs to choose too.
        let pad = &pad[..pad.len().min(crate::ping::MAX_PING_PAYLOAD as usize)];
        let total = hdr_len + pad.len();
        let Some(next) = self.resolve_next_hop(now, req.orig) else {
            trace!(pinger = ?req.orig, "drop: no route back to the pinger");
            return RxOutcome::empty();
        };
        if total > reply.payload.len() {
            trace!(total, "drop: echo reply does not fit the transmit buffer");
            return RxOutcome::empty();
        }

        let rsp = BatmanEchoPacket {
            packet_type: BatmanPacketType::EchoReply.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: req.orig,
            orig: self.batman.self_ident,
            seqno: req.seqno,
            req_hops: req.hops,
            hops: 0,
        };
        reply.payload[..hdr_len].copy_from_slice(rsp.as_bytes());
        reply.payload[hdr_len..total].copy_from_slice(pad);
        trace!(pinger = ?req.orig, ?next, "ping: answering probe");
        RxOutcome {
            forward: Some(LinkFrameData {
                dst: next,
                protocol: ETH_P_BATMAN,
                payload: &reply.payload[..total],
            }),
            deliver_local: None,
            pin_egress_iface: None,
        }
    }

    /// Credit an `EchoReply` to the running ping session, if it answers one of
    /// that session's probes.
    fn record_echo_reply(&mut self, now: Duration, frame: &LinkFrame) {
        // The round trip closing on one of our own probes.
        // Terminates in the session, never the host TAP.
        // `record_reply` judges whether it answers anything
        // we actually asked — wrong peer, unknown sequence
        // number, or one already resolved are all dropped
        // there rather than being allowed to move a
        // measurement.
        if let Ok((rsp, _)) = BatmanEchoPacket::read_from_prefix(&frame.payload) {
            let seqno = u16::from_be(rsp.seqno);
            // `credited` is false for a duplicate, a
            // straggler past its timeout, a reply from a
            // node we are not pinging — and for one
            // arriving at a node running no session at all,
            // which is why this sits outside the
            // `Some(session)` test rather than inside it. A
            // node receiving unsolicited echo replies has
            // nothing else that would tell it so.
            let credited = self.ping.as_mut().is_some_and(|session| {
                session.record_reply(now, rsp.orig, seqno, rsp.req_hops, rsp.hops)
            });
            trace!(peer = ?rsp.orig, seqno, credited, "ping: reply received");
        }
    }

    /// A fresh broadcast: the inner frame goes to the host, and the re-flood
    /// the engine wrote into `reply` goes back out.
    fn deliver_and_reflood<'rx, 'tx>(
        frame: &'rx LinkFrame,
        reply: LinkFrameDataMut<'tx>,
    ) -> RxOutcome<'rx, 'tx> {
        // A fresh broadcast: deliver the inner frame locally
        // *and* propagate the re-flood the engine wrote into
        // `reply` (TTL decremented, addressed to BROADCAST).
        let forward = if reply.protocol != 0 {
            let len = frame.payload.len().min(reply.payload.len());
            Some(LinkFrameData {
                dst: reply.dst,
                protocol: reply.protocol,
                payload: &reply.payload[..len],
            })
        } else {
            None
        };
        RxOutcome {
            forward,
            deliver_local: frame.payload.get(Self::inner_offset(&frame.payload)..),
            pin_egress_iface: None,
        }
    }

    /// The `OgmEcho` telling a direct neighbour its OGM arrived, for an OGM
    /// this node will not re-flood. `None` when the engine owes none.
    fn ogm_echo<'tx>(
        &mut self,
        frame: &LinkFrame,
        mut reply: LinkFrameDataMut<'tx>,
    ) -> Option<LinkFrameData<'tx>> {
        if !self.batman.echo_direct_ogm(frame, &mut reply) {
            return None;
        }
        Some(LinkFrameData {
            dst: reply.dst,
            protocol: reply.protocol,
            payload: &reply.payload[..OGM_ECHO_LEN],
        })
    }

    /// Byte offset of the inner (host) payload within a BATMAN packet payload,
    /// i.e. the size of the BATMAN header that must be stripped before local
    /// delivery.  Determined from the packet sub-type byte; unknown types are
    /// delivered whole (offset 0).
    fn inner_offset(payload: &[u8]) -> usize {
        match payload.first().copied().and_then(BatmanPacketType::from_u8) {
            Some(BatmanPacketType::Unicast) => core::mem::size_of::<BatmanUnicastPacket>(),
            Some(BatmanPacketType::UnicastTracked) => {
                core::mem::size_of::<BatmanUnicastTrackedPacket>()
            }
            Some(BatmanPacketType::UnicastTrackedOpen) => {
                core::mem::size_of::<BatmanUnicastTrackedOpenPacket>()
            }
            // A report has no inner frame, and must never reach the host.
            Some(BatmanPacketType::DeliveryReport) | Some(BatmanPacketType::DeliveryReportOpen) => {
                payload.len()
            }
            // **Not just the fixed header.** A multicast frame carries its
            // destination list between the header and the encapsulated frame,
            // so the inner payload starts past `n_dests` addresses too.
            // Skipping only the header hands the host the listeners' MAC
            // addresses prepended to its own frame. Parsed rather than
            // arithmetic on a raw byte, so a malformed list yields the whole
            // length (an empty inner frame) instead of an offset past the end.
            Some(BatmanPacketType::Mcast) => McastPacketView::parse(payload)
                .map(|v| payload.len() - v.inner.len())
                .unwrap_or(payload.len()),
            Some(BatmanPacketType::Bcast) => core::mem::size_of::<BatmanBroadcastPacket>(),
            Some(BatmanPacketType::CertReq) => core::mem::size_of::<BatmanCertReqPacket>(),
            Some(BatmanPacketType::CertReply) => core::mem::size_of::<BatmanCertReplyPacket>(),
            Some(BatmanPacketType::RenewReq) => core::mem::size_of::<BatmanRenewReqPacket>(),
            Some(BatmanPacketType::RenewReply) => core::mem::size_of::<BatmanRenewReplyPacket>(),
            Some(BatmanPacketType::EchoRequest) | Some(BatmanPacketType::EchoReply) => {
                core::mem::size_of::<BatmanEchoPacket>()
            }
            // Never locally *delivered* — both terminate in auth state before
            // routing sees them — but their bodies (a nonce, a report and tag) are read
            // through [`inner_body`](Self::inner_body) like any other, and the
            // catch-all below would hand the auth module the header too.
            Some(BatmanPacketType::NextHopChallenge) => {
                core::mem::size_of::<BatmanNextHopChallengePacket>()
            }
            Some(BatmanPacketType::NextHopResponse) => {
                core::mem::size_of::<BatmanNextHopResponsePacket>()
            }
            _ => 0,
        }
    }

    /// The inner (host or control-plane) payload of a BATMAN packet: the
    /// bytes past whatever header [`inner_offset`](Self::inner_offset) says
    /// this sub-type carries.
    ///
    /// Empty when the offset runs past the end, which a malformed frame can
    /// arrange — so every caller is handed a slice it can parse rather than an
    /// index it has to bound itself.
    fn inner_body(payload: &[u8]) -> &[u8] {
        payload.get(Self::inner_offset(payload)..).unwrap_or(&[])
    }

    /// Emit this node's due `RenewReq`, if one is due and there is a path to
    /// the authority to put it on.
    ///
    /// Lends the auth module a [`Paths`](crate::auth::Paths) view of the
    /// routing engine and lets it build the whole frame — see
    /// [`OgmAuth::poll_renewal`], which documents the pacing, the alarm and
    /// every reason this answers `None`.
    pub fn poll_renewal<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        self.auth.as_mut()?.poll_renewal(now, &self.batman, tx_buf)
    }

    /// Time from `now` until this node next evaluates whether to renew, or
    /// `None` when it has no authority recorded to renew against.
    ///
    /// A shell that sleeps must fold this into the same `min` as
    /// [`next_broadcast_after`](Self::next_broadcast_after) and its siblings.
    /// See [`OgmAuth::next_renewal_after`].
    pub fn next_renewal_after(&self, now: Duration) -> Option<Duration> {
        self.auth.as_ref()?.next_renewal_after(now)
    }

    /// Build the `RenewReply` carrying `cert` back to `requester`, addressed to
    /// the next hop toward them.
    ///
    /// The authority's half of the exchange, called by the driver once the
    /// certificate authority has re-issued. See [`OgmAuth::send_renew_reply`].
    pub fn send_renew_reply<'tx>(
        &mut self,
        now: Duration,
        requester: Mac,
        cert: &MembershipCert,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        self.auth
            .as_mut()?
            .send_renew_reply(now, &self.batman, requester, cert, tx_buf)
    }

    /// Take the verified renewal request this node is holding for its driver,
    /// if any.
    ///
    /// The seam design 24 §4.3 opens: the auth module proved who asked, the
    /// certificate authority decides whether to re-issue, and they are on
    /// different executors since design 13. See
    /// [`OgmAuth::take_renewal_request`].
    pub fn take_renewal_request(&mut self) -> Option<crate::auth::VerifiedRenewal> {
        self.auth.as_mut()?.take_renewal_request()
    }

    /// Take the renewed certificate this node has installed and not yet had
    /// made durable, if any.
    ///
    /// The handoff from the `no_std` core, which can change the credential it
    /// runs under, to the shell that owns the medium it has to be written to.
    /// Taken once — see [`OgmAuth::take_renewed_cert`].
    pub fn take_renewed_cert(&mut self) -> Option<MembershipCert> {
        self.auth.as_mut()?.take_renewed_cert()
    }

    /// Renewal requests this node has put on the wire since boot.
    ///
    /// Zero when auth is disabled — there is no credential to renew.
    pub fn renewal_requests_sent(&self) -> u64 {
        self.auth
            .as_ref()
            .map(|a| a.renewal_requests_sent())
            .unwrap_or(0)
    }

    /// Re-issued certificates this node has accepted and installed since boot.
    ///
    /// The **gap** from [`renewal_requests_sent`](Self::renewal_requests_sent)
    /// is the signal, not either number alone (design 24 §7): a board that is
    /// asking and not being answered is the failure this path exists to make
    /// visible, and it looks identical to a healthy board in any single
    /// counter.
    pub fn renewal_replies_accepted(&self) -> u64 {
        self.auth
            .as_ref()
            .map(|a| a.renewal_replies_accepted())
            .unwrap_or(0)
    }

    /// Decide how to deliver a multicast frame for `group`: as individual
    /// unicasts to each known listener (when 1..=[`MCAST_FANOUT`] are known)
    /// or by flooding (no listeners known, or too many to be worth it).
    pub fn mcast_plan(&self, group: Mac) -> McastPlan {
        let count = self.batman.mcast_listeners(group).count();
        if (1..=MCAST_FANOUT).contains(&count) {
            McastPlan::Unicast
        } else {
            McastPlan::Flood
        }
    }

    /// The originators that have announced interest in `group` — the targets
    /// for [`McastPlan::Unicast`].  Borrows `self`; allocates nothing.
    pub fn mcast_targets(&self, group: Mac) -> impl Iterator<Item = Mac> + '_ {
        self.batman.mcast_listeners(group)
    }

    /// Set the multicast groups the local host listens to (typically from IGMP
    /// snooping).  They are announced to the mesh in this node's OGMs so other
    /// routers forward the corresponding multicast traffic toward us.
    pub fn set_local_mcast_groups(&mut self, now: core::time::Duration, groups: &[Mac]) {
        self.batman.set_local_mcast_groups(now, groups);
        self.report_full_table();
    }

    /// Wrap host data for a whole set of multicast listeners, emitting one
    /// frame per next hop into `out` (design 17 §4.2).
    ///
    /// Called **once with the entire target set**, not once per listener: the
    /// router resolves each destination to its next hop and groups by it, so
    /// listeners sharing a next hop travel in a single frame and every hop they
    /// share is paid for once. **The sender excludes itself** — a member that
    /// is also the originator already has the frame — which is why nothing is
    /// ever addressed back toward the originator.
    ///
    /// A destination with no proven next hop is dropped from the list, counted
    /// via [`mcast_unroutable_dests`](Self::mcast_unroutable_dests), and the
    /// rest still sent. Returns [`LocalSendError::AuthLocked`] while
    /// [`auth_locked`](Self::auth_locked), and
    /// [`LocalSendError::RouteUnproven`] when *no* group could be emitted at
    /// all — a partial send is `Ok`, so a caller that needs to know how much
    /// went out reads the counters rather than the result.
    pub fn handle_local_mcast(
        &mut self,
        now: Duration,
        dests: &[Mac],
        payload: &[u8],
        tx_buf: &mut [u8],
        out: &mut dyn FrameSink,
    ) -> Result<(), LocalSendError> {
        if self.auth_locked() {
            trace_drop("auth locked, suppressing local multicast egress");
            return Err(LocalSendError::AuthLocked);
        }
        if dests.is_empty() {
            return Err(LocalSendError::RouteUnproven);
        }

        // Resolve every listener to its next hop and group by that hop, so
        // listeners sharing one travel in a single frame. **The sender excludes
        // itself**: a member that is also the originator already has the frame,
        // which is why nothing is ever sent back toward the originator.
        let mut routed: heapless::Vec<(Mac, Mac), MAX_MCAST_DESTS> = heapless::Vec::new();
        for &dest in dests {
            if dest == self.self_ident() {
                continue;
            }
            self.batman.note_used(dest);
            let Some(next) = self.resolve_next_hop(now, dest) else {
                // The quiet failure of the whole scheme, and worse here than on
                // a relay: this node is the source, so the loss is total rather
                // than a missed forward. Counted, and the rest of the list
                // still goes.
                self.mcast_unroutable_local = self.mcast_unroutable_local.saturating_add(1);
                trace!(?dest, "drop: route known but no proven next hop");
                continue;
            };
            if routed.push((next, dest)).is_err() {
                // Unreachable while `MCAST_FANOUT == MAX_MCAST_DESTS`, which a
                // static assertion pins — but this is `pub`, so a caller may
                // pass a list it did not get from `mcast_targets`. Never a
                // silent truncation.
                self.mcast_unroutable_local = self
                    .mcast_unroutable_local
                    .saturating_add((dests.len() - routed.len()) as u32);
                trace!(
                    dropped = dests.len() - routed.len(),
                    "drop: listener set past capacity"
                );
                break;
            }
        }
        if routed.is_empty() {
            return Err(LocalSendError::RouteUnproven);
        }

        let mut done: heapless::Vec<Mac, MAX_MCAST_DESTS> = heapless::Vec::new();
        let mut emitted = 0usize;
        for &(next, _) in routed.iter() {
            if done.contains(&next) {
                continue;
            }
            let _ = done.push(next);

            let mut group: heapless::Vec<Mac, MAX_MCAST_DESTS> = heapless::Vec::new();
            for &(n, dest) in routed.iter() {
                if n == next {
                    let _ = group.push(dest);
                }
            }

            let Some(len) = write_mcast(50, McastAuthForm::Tag, &group, payload, tx_buf) else {
                self.note_oversize_drop();
                return Err(LocalSendError::BufferTooSmall);
            };
            if out.push(LinkFrameData {
                dst: next,
                protocol: ETH_P_BATMAN,
                payload: &tx_buf[..len],
            }) {
                emitted += 1;
            } else {
                // `trace!`, not `warn!`: a host application drives this at
                // packet rate, and CLAUDE.md keeps hot paths off the bounded
                // log ring. The counter is what makes it visible.
                self.mcast_group_drops = self.mcast_group_drops.saturating_add(group.len() as u32);
                trace!(?next, "drop: no room to emit a local multicast group");
            }
        }

        if emitted == 0 {
            return Err(LocalSendError::RouteUnproven);
        }
        Ok(())
    }

    /// Drive periodic router maintenance at time `now`, returning a
    /// Trickle-paced OGM broadcast to emit (built into `tx_buf`) when one is
    /// due, or `None` otherwise.  Called each tick of the executor loop.
    ///
    /// `iface_idx` is the interface the OGM is built for, and `tx_buf` may be
    /// sized to that link's cap. It is handed to the authentication
    /// augmentation, which attaches the revocations that link is still owed,
    /// and used for nothing else (design 45 §3.1). `tx_buf` must
    /// hold at least [`RouterOps::ogm_floor`](router_ops::RouterOps::ogm_floor)
    /// bytes: the engine writes the bare OGM unchecked.
    #[tracing::instrument(skip_all, level = "info")]
    pub fn poll<'tx>(
        &mut self,
        now: core::time::Duration,
        iface_idx: usize,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        // Arm a self-revocation that was held for its effective instant or for
        // a clock. Checked here because this is the periodic hook: a node with
        // no inbound traffic would otherwise never re-evaluate it.
        self.apply_self_revocation();
        // Fail closed: locked nodes originate nothing (total mesh silence)
        // until a valid membership cert is installed.
        if self.auth_locked() {
            trace_drop("auth locked, suppressing OGM emission");
            // It hears nothing either, so what it held still has to age out.
            self.batman.age_out(now);
            self.prune_link_quality(now);
            return None;
        }
        // 3. Handle BATMAN outgoing maintenance ticks
        let broadcast = Mac::BROADCAST;
        // Take only the produced length so the borrow of `tx_buf` ends and we can
        // re-borrow it mutably to append the auth TVLVs below.
        let produced = self
            .batman
            .produce_periodic_broadcast(now, tx_buf)
            .map(|p| p.len());
        self.prune_link_quality(now);
        if let Some(len) = produced {
            // When auth is enabled, append our cert (or, under lazy cert
            // distribution, just its fingerprint) + OGM signature so peers
            // can verify this OGM; the engine already wrote the base OGM
            // into tx_buf.
            let final_len = match self.auth.as_mut() {
                Some(auth) if self.lazy_cert_distribution => {
                    auth.augment_ogm_lazy(iface_idx, tx_buf, len)
                }
                Some(auth) => auth.augment_ogm(iface_idx, tx_buf, len),
                None => Some(len),
            };
            let Some(final_len) = final_len else {
                // Augmentation failed (buffer too small for the cert/
                // fingerprint + signature, or `tvlv_len` would overflow).
                // Never fall back to broadcasting the un-augmented,
                // unsigned OGM the engine already wrote into `tx_buf`: an
                // auth-enabled peer would reject it, but an open node on a
                // mixed mesh would install a route to this node with zero
                // cryptographic backing — fail-open on exactly the guarantee
                // this feature exists to provide. Suppress this emission
                // instead; the next Trickle round retries.
                //
                // Latched: a link too small for the additions fails on every
                // round, so only the first failure is worth an operator's
                // attention (design 45 §3.4).
                if self.ogm_augment_failure_warned {
                    trace!(
                        iface_idx,
                        "drop: OGM augmentation failed (buffer too small for the mesh MTU?)"
                    );
                } else {
                    self.ogm_augment_failure_warned = true;
                    warn!(
                        iface_idx,
                        "auth: dropping OGM emission — augmentation failed (buffer too small for the mesh MTU?)"
                    );
                }
                return None;
            };
            // Flood the OGM out of every radio interface to map the surrounding topology
            return Some(LinkFrameData {
                dst: broadcast,
                protocol: DEFAULT_BATMAN_ETHER_TYPE,
                payload: &tx_buf[..final_len],
            });
        }
        None
    }

    /// Everything [`poll`](Self::poll) does besides sending: act on a held
    /// self-revocation, and forget neighbors and routes that have gone quiet.
    ///
    /// For an interface that is due but whose `tx_ogm` is off. A node that only
    /// listens would otherwise never forget anything it heard.
    pub fn poll_silently(&mut self, now: core::time::Duration) {
        self.apply_self_revocation();
        self.batman.age_out(now);
        self.prune_link_quality(now);
    }

    /// Drop the link-quality rows of neighbors the engine has just purged, so an
    /// inspection API (e.g. the management API's link-quality RPC) can never
    /// keep reporting a neighbor the routing table has already forgotten.
    fn prune_link_quality(&mut self, now: core::time::Duration) {
        let batman = &self.batman;
        self.link_quality
            .retain_live(|neighbor| batman.originator_table.contains_key(&neighbor));
        self.link_quality.expire_silent(Millis::from_duration(now));
    }

    /// Build a keep-alive heartbeat to emit into `tx_buf`, or `None` if
    /// suppressed. No `now` needed — a keep-alive carries no sequence number on
    /// the wire, and when auth is enabled its signed trailer draws a replay
    /// counter from the node's single outgoing sequence rather than from any
    /// clock (design 20 §4.3). Like [`poll`](Self::poll), a keep-alive is signed
    /// ([`OgmAuth::augment_keepalive`](auth::OgmAuth::augment_keepalive))
    /// when auth is on, verified by peers against the sender's cert cached
    /// from a prior OGM rather than a cert/fingerprint resent on every
    /// heartbeat.
    pub fn poll_keepalive<'tx>(&mut self, tx_buf: &'tx mut [u8]) -> Option<LinkFrameData<'tx>> {
        // Fail closed, same as `poll`: a locked node originates nothing.
        if self.auth_locked() {
            trace_drop("auth locked, suppressing keep-alive emission");
            return None;
        }
        let Some(len) = self.batman.produce_keepalive(tx_buf).map(|p| p.len()) else {
            trace_drop("tx buffer too small for keepalive header");
            return None;
        };
        let final_len = match self.auth.as_mut() {
            Some(auth) => {
                let Some(final_len) = auth.augment_keepalive(tx_buf, len) else {
                    // Never fall back to broadcasting the unsigned keep-alive:
                    // an auth-enabled peer would reject it, but a node that
                    // hasn't yet enabled auth would accept it as-is — the same
                    // fail-open risk `poll` avoids for OGMs.
                    warn!(
                        "auth: dropping keep-alive emission — signature augmentation failed (buffer too small?)"
                    );
                    return None;
                };
                final_len
            }
            None => len,
        };
        Some(LinkFrameData {
            dst: Mac::BROADCAST,
            protocol: DEFAULT_BATMAN_ETHER_TYPE,
            payload: &tx_buf[..final_len],
        })
    }

    /// Produce a next-hop proof challenge for one neighbor still awaiting one,
    /// if any is due.
    ///
    /// Returns the frame to send and the neighbor it is addressed to. Call in
    /// a loop until `None`: the selected candidate is marked challenged before
    /// anything can fail below, so the candidate set shrinks and the loop
    /// terminates.
    ///
    /// A candidate whose key this node does not hold is passed over, and is not
    /// marked. That is the ordinary state of an uncredentialed relay, exactly
    /// the attacker this feature defends against, so it must not stand in the
    /// way of the candidates behind it. It is also a neighbor whose key a full
    /// cache displaced: its key comes back with its next advert and may soon be
    /// displaced again, so it has to be challenged then, not a backoff later.
    ///
    /// `None` when auth is off (nothing to prove with), when the node is
    /// auth-locked (it originates nothing), when every candidate with a key has
    /// either proven itself or been challenged too recently to retry, or when
    /// the transmit buffer was too small for the frame.
    pub fn poll_challenge<'tx>(
        &mut self,
        now: core::time::Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<(Mac, LinkFrameData<'tx>)> {
        if self.auth_locked() {
            trace_drop("auth locked, suppressing challenge emission");
            return None;
        }
        // Pick one candidate, ending the borrow before mutating below.
        let auth = self.auth.as_ref()?;
        let candidate = self
            .batman
            .challenge_candidates(now)
            .find(|m| auth.has_live_key(*m));
        let target = match candidate {
            Some(target) => target,
            // Nobody to prove for routing: a neighbour whose key needs a hold
            // (`OgmAuth::hold_key`). Taken even when it is too soon to ask
            // again, since its next frame repeats the request.
            None => self
                .auth
                .as_mut()?
                .take_unheld_sender()
                .filter(|m| self.batman.sender_challenge_due(now, *m))?,
        };

        // Marked whatever follows, or a frame that cannot be built would be
        // offered again by every call of the driver's loop.
        self.batman.note_challenged(now, target);

        // The whole of this method's routing content is the two lines above:
        // *which* neighbour is due, and recording that it was asked. The frame
        // itself is the auth module's — it holds the keys — and it is
        // link-local, so there is no `Paths` view to lend. See `auth/proof.rs`
        // for why the schedule and the keys stay on opposite sides of this
        // line.
        let frame = self.auth.as_mut()?.build_challenge_frame(target, tx_buf)?;
        debug!(neighbor = ?target, "auth: challenging candidate next hop");
        Some((target, frame))
    }

    /// Start a reachability-probe session against `target`, replacing whatever
    /// session was running, and return the handle a client presents to read it.
    ///
    /// Zero for any of `count`, `interval`, `timeout` or `payload_len` means
    /// "use this node's default", so a caller can ask for a plain ping without
    /// restating `ping(8)`'s conventions; `count` and `payload_len` are clamped
    /// to [`MAX_PING_COUNT`] and [`MAX_PING_PAYLOAD`]. Clamping happens *here*,
    /// at the one point a request becomes a session, rather than inside
    /// [`PingSession`] — so there is one set of rules and one place to read
    /// them, and the session type has no opinion about what a caller may ask
    /// for.
    ///
    /// Returns the handle **and the session it installed**, so a caller reads
    /// the settings actually in force off the session rather than re-deriving
    /// the defaulting and clamping rules. Handing the session back rather than
    /// making the caller look it up by handle is deliberate: a lookup would
    /// have to assume this method always installs one, and the first early
    /// return added here would turn that assumption into a panic on a
    /// management path.
    ///
    /// The handle is never zero and never repeats within a node's uptime. See
    /// [`ping_session`](Self::ping_session) for what it is for.
    ///
    /// [`MAX_PING_COUNT`]: crate::ping::MAX_PING_COUNT
    /// [`MAX_PING_PAYLOAD`]: crate::ping::MAX_PING_PAYLOAD
    /// [`PingSession`]: crate::ping::PingSession
    pub fn start_ping(
        &mut self,
        now: core::time::Duration,
        target: Mac,
        count: u16,
        interval: core::time::Duration,
        timeout: core::time::Duration,
        payload_len: u16,
    ) -> (u32, &crate::ping::PingSession) {
        use crate::ping;

        let count = match count {
            0 => ping::DEFAULT_PING_COUNT,
            n => n.min(ping::MAX_PING_COUNT),
        };
        let interval = if interval.is_zero() {
            ping::DEFAULT_PING_INTERVAL
        } else {
            interval.clamp(ping::MIN_PING_INTERVAL, ping::MAX_PING_INTERVAL)
        };
        let timeout = if timeout.is_zero() {
            ping::DEFAULT_PING_TIMEOUT
        } else {
            timeout.clamp(ping::MIN_PING_INTERVAL, ping::MAX_PING_INTERVAL)
        };
        let payload_len = match payload_len {
            0 => ping::DEFAULT_PING_PAYLOAD,
            n => n.min(ping::MAX_PING_PAYLOAD),
        };

        let session_seq = self.next_ping_seq;
        // Wrap back to 1, never 0: zero is reserved for "no session".
        self.next_ping_seq = self.next_ping_seq.checked_add(1).unwrap_or(1);

        // Hand this session its own block of probe sequence numbers rather than
        // restarting at zero. See `next_probe_seqno` for why: a reply carries
        // no session identifier, so reused numbers let a displaced session's
        // late replies be credited to its replacement.
        let first_seqno = self.next_probe_seqno;
        self.next_probe_seqno = self.next_probe_seqno.wrapping_add(count);

        debug!(?target, count, session_seq, "ping: starting session");
        (
            session_seq,
            self.ping.insert(ping::PingSession::new(
                session_seq,
                target,
                ping::PingConfig {
                    count,
                    interval,
                    timeout,
                    payload_len,
                },
                first_seqno,
                now,
            )),
        )
    }

    /// The running probe session, if `session_seq` is the handle that started
    /// it.
    ///
    /// A mismatched handle reads `None` rather than the current session, which
    /// is the whole reason a handle is issued: a node runs one session at a
    /// time, so a client whose session had been displaced would otherwise poll
    /// on and silently report somebody else's round trips as its own.
    pub fn ping_session(&self, session_seq: u32) -> Option<&crate::ping::PingSession> {
        self.ping
            .as_ref()
            .filter(|s| s.session_seq() == session_seq)
    }

    /// Stop the running probe session, if `session_seq` is the handle that
    /// started it, and return it so the caller can report its final statistics.
    ///
    /// Handle-guarded for the same reason [`ping_session`](Self::ping_session)
    /// is, and the stakes are higher here: without the guard a client polling a
    /// session that had already been displaced would cancel *somebody else's*
    /// run on its way out.
    ///
    /// `None` means there was nothing of this client's to cancel — already
    /// finished, already displaced, or never started. That is not an error, and
    /// callers treat it as success: cancelling is what a client does while
    /// leaving, and a session that has already stopped is the outcome it wanted.
    pub fn cancel_ping(&mut self, session_seq: u32) -> Option<&crate::ping::PingSession> {
        let session = self
            .ping
            .as_mut()
            .filter(|s| s.session_seq() == session_seq)?;
        session.cancel();
        debug!(session_seq, "ping: session cancelled");
        Some(session)
    }

    /// Drive the running probe session at `now`: age out whatever has stopped
    /// waiting, then build the probe that has fallen due, if any.
    ///
    /// **At most one probe per call, paced from `now`.** A driver that slept
    /// through several intervals — a quiet mesh, a busy board — must not wake
    /// to a burst of back-to-back probes: that would measure the burst rather
    /// than the path, and on a duty-cycle-limited radio it would spend the
    /// budget the session was supposed to be measuring. Deliberately unlike
    /// [`poll`](Self::poll) and [`poll_challenge`](Self::poll_challenge), whose
    /// callers loop until `None`.
    ///
    /// Returns `None` when nothing is due, when the session is finished, or
    /// when the target has no live route — that last case is not silence: it
    /// records a [`ProbeState::NoRoute`] row, so an operator is told this node
    /// could not even try rather than waiting out a timeout for an answer that
    /// was never coming.
    ///
    /// Suppressed entirely while [`auth_locked`](Self::auth_locked), like every
    /// other originator here.
    ///
    /// [`ProbeState::NoRoute`]: crate::ping::ProbeState::NoRoute
    pub fn poll_ping<'tx>(
        &mut self,
        now: core::time::Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        // Ageing runs first, and before the lock check below: a session that
        // was running when this node went inert must still converge, or
        // `next_ping_after` reports a deadline forever and the driver that
        // folded it into its sleep spins.
        self.ping.as_mut()?.expire(now);

        let session = self.ping.as_ref()?;
        if !session.due(now) {
            return None;
        }

        // Fail closed, like every other originator here — but by *recording*
        // the probe rather than returning without advancing it. Returning
        // early would leave the probe due forever, and a shell that sleeps on
        // `next_ping_after` would wake on a zero deadline it can never
        // discharge. `NoRoute` is also the honest report: this node could not
        // put the probe on a wire.
        if self.auth_locked() {
            trace_drop("auth locked, suppressing probe emission");
            if let Some(session) = self.ping.as_mut() {
                session.record_no_route(now);
            }
            return None;
        }
        let target = session.target();
        let payload_len = usize::from(session.payload_len());

        let Some(next_hop) = self.resolve_next_hop(now, target) else {
            trace!(?target, "ping: no live route to the target");
            // Cannot fail: `self.ping` was `Some` two lines above and nothing
            // between here and there can clear it.
            if let Some(session) = self.ping.as_mut() {
                session.record_no_route(now);
            }
            return None;
        };

        let hdr_len = core::mem::size_of::<BatmanEchoPacket>();
        // Shrink the pad to what this node's transmit buffer can actually hold.
        // A probe's pad is a *request* — "send one this big" — and honouring a
        // smaller one still measures the path, where refusing outright would
        // leave an operator with no answer at all because they named a size the
        // link cannot carry.
        //
        // The reservation matters as much as the cap. A probe is a directed
        // frame, so when auth is on the driver appends a pairwise tag *after*
        // this body; filling the buffer exactly would leave no room for it and
        // the shell would drop the frame on the way out — which reaches the
        // operator as a timeout on a working path, the least useful answer
        // available.
        let reserved = if self.auth.is_some() {
            crate::auth::DIRECTED_TRAILER_LEN
        } else {
            0
        };
        let room = tx_buf.len().saturating_sub(hdr_len + reserved);
        let payload_len = payload_len.min(room);
        let total = hdr_len + payload_len;
        if total > tx_buf.len() {
            // Only reachable when the buffer cannot hold even the 19-byte
            // header — a node that cannot originate *any* mesh frame, an OGM
            // being larger than that. Recorded rather than skipped: leaving the
            // probe unadvanced would spin, since `next_ping_after` would go on
            // reporting it due. `NoRoute` is also what an operator should read
            // here — this node could not put the probe on a wire.
            debug!(
                total,
                buf_len = tx_buf.len(),
                "ping: transmit buffer cannot hold a probe header"
            );
            if let Some(session) = self.ping.as_mut() {
                session.record_no_route(now);
            }
            return None;
        }

        // Cannot fail, as above. The emitted pad is recorded alongside, so what
        // the session reports is what went on the wire rather than what was
        // asked for — the difference is the whole point of an MTU probe.
        let session = self.ping.as_mut()?;
        session.note_payload_emitted(payload_len as u16);
        let seqno = session.record_sent(now);

        let hdr = BatmanEchoPacket {
            packet_type: BatmanPacketType::EchoRequest.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: target,
            orig: self.batman.self_ident,
            seqno: seqno.to_be(),
            req_hops: 0,
            hops: 0,
        };
        tx_buf[..hdr_len].copy_from_slice(hdr.as_bytes());
        // A recognisable, non-zero fill, so a probe's pad is distinguishable
        // from a buffer that was never written when one turns up in a capture.
        tx_buf[hdr_len..total].fill(0xa5);

        trace!(?target, ?next_hop, seqno, "ping: emitting probe");
        Some(LinkFrameData {
            dst: next_hop,
            protocol: ETH_P_BATMAN,
            payload: &tx_buf[..total],
        })
    }

    /// Time from `now` until the running probe session next needs servicing, or
    /// `None` when there is no unfinished session.
    ///
    /// A shell that sleeps must fold this into the same `min` as
    /// [`next_broadcast_after`](Self::next_broadcast_after) and its siblings.
    /// Leaving it out welds probing to whatever else happens to wake the loop,
    /// which on a settled mesh is a full Trickle `i_max` — long enough that
    /// every probe in the session would time out before its turn came.
    pub fn next_ping_after(&self, now: core::time::Duration) -> Option<core::time::Duration> {
        self.ping.as_ref()?.next_due_after(now)
    }

    /// Install (or replace) the adaptive OGM schedule for mesh interface `idx`,
    /// supplying that link's `i_min`/`i_max` at runtime.  Call once per interface
    /// when wiring up the driver; see
    /// [`BatmanEngine::configure_interface_ogm`](batman::BatmanEngine::configure_interface_ogm).
    pub fn configure_interface_ogm(
        &mut self,
        idx: usize,
        i_min: core::time::Duration,
        i_max: core::time::Duration,
        now: core::time::Duration,
    ) {
        self.batman.configure_interface_ogm(idx, i_min, i_max, now);
        // Register the interface so its throughput is reported from startup,
        // even before it has carried any traffic.
        self.touch_iface(idx);
    }

    /// Apply a runtime override of interface `idx`'s Trickle/OGM bounds,
    /// received over the management API (`SetConfig`) rather than at startup
    /// wiring. Unlike [`configure_interface_ogm`](CentralRouter::configure_interface_ogm),
    /// which is also used to *provision* new interfaces at startup, this only
    /// overrides an interface already registered by startup wiring: `idx` must
    /// be below [`num_interfaces`](CentralRouter::num_interfaces), else this
    /// returns `false` and leaves the router untouched — in particular it does
    /// *not* mark [`runtime_config_active`](CentralRouter::runtime_config_active),
    /// so that flag never lies about an override having taken effect. On
    /// success, like `configure_interface_ogm`, this replaces the interface's
    /// Trickle timer outright: any backoff already grown toward the old
    /// `i_max` is discarded and the interface resets to firing within
    /// `[i_min/2, i_min)` of `now` — expect a burst of OGMs shortly after
    /// calling this on a live interface.
    pub fn apply_runtime_trickle_config(
        &mut self,
        idx: usize,
        i_min: core::time::Duration,
        i_max: core::time::Duration,
        now: core::time::Duration,
    ) -> bool {
        if idx >= self.num_interfaces() {
            return false;
        }
        self.configure_interface_ogm(idx, i_min, i_max, now);
        self.runtime_config_active = true;
        true
    }

    /// Apply a runtime override of interface `idx`'s participation
    /// [`features`](crate::features::LinkFeatures), received over the management
    /// API (`SetConfig`) rather than at startup wiring.  Like
    /// [`apply_runtime_trickle_config`](Self::apply_runtime_trickle_config),
    /// this only overrides an interface already registered by startup wiring:
    /// `idx` must be below [`num_interfaces`](Self::num_interfaces), else it
    /// returns `false` and leaves the router untouched (in particular it does
    /// *not* mark [`runtime_config_active`](Self::runtime_config_active), so
    /// that flag never lies about an override having taken effect).  The new
    /// features take effect on the very next frame: the receive gates are read
    /// per-frame in [`handle_frame_with_metrics`](Self::handle_frame_with_metrics)
    /// and the transmit gates via [`link_may_tx`](Self::link_may_tx) on each
    /// dispatch, and OGM emission is governed by the always-armed timer plus the
    /// live `tx_ogm` check — turning that flag on only pulls the timers back to
    /// `i_min`, so that neighbors hear of this node promptly.
    /// `tx_keepalive` is the one exception: it *is* re-armed/disarmed here
    /// against `now`, since (unlike `tx_ogm`) its timer only exists at all
    /// while a schedule is configured.
    ///
    /// `features` is a full replacement; a caller wanting to flip a single flag
    /// merges its change onto [`link_features(idx)`](Self::link_features) first.
    pub fn apply_runtime_link_features(
        &mut self,
        idx: usize,
        features: crate::features::LinkFeatures,
        now: core::time::Duration,
    ) -> bool {
        if idx >= self.num_interfaces() {
            return false;
        }
        // Here and not in `set_link_features`: at wiring time there are no
        // exemptions to clear, and with the call there the compiler builds the
        // router in a stack temporary inside the embedded driver's constructor,
        // which put the WL55 over its stack budget (`just stack-budget-wl55jc`).
        if features.tx_ogm && !self.link_features(idx).tx_ogm {
            self.batman.clear_exempt(idx);
            // The schedule backed off while this link sent nothing.
            self.batman.reset_ogm_timers(now);
        }
        self.set_link_features(idx, features);
        // `tx_data` decides which neighbors data can be sent through.
        self.batman.recompute_all_best(now);
        // Keep the keep-alive timer bank in sync with the new features: a
        // `tx_keepalive` that changed from `None` to `Some` (or vice versa,
        // or to a different interval) must re-arm/disarm the timer here, not
        // just update the stored flag — this is the one piece of a link's
        // features with its own independent scheduling state to keep current.
        self.configure_interface_keepalive(idx, features.tx_keepalive.map(|c| c.interval()), now);
        self.runtime_config_active = true;
        true
    }

    /// Whether this node currently has a runtime configuration override
    /// applied, as opposed to running purely off its startup configuration.
    pub fn runtime_config_active(&self) -> bool {
        self.runtime_config_active
    }

    /// Time until the soonest interface is next due to emit an OGM, as of `now`.
    /// The driver sleeps for this long before its next periodic emission.
    pub fn next_broadcast_after(&self, now: core::time::Duration) -> core::time::Duration {
        self.batman.next_broadcast_after(now)
    }

    /// The index of the interface most overdue to emit an OGM as of `now`, or
    /// `None` when none is yet due.
    pub fn due_interface(&self, now: core::time::Duration) -> Option<usize> {
        self.batman.due_interface(now)
    }

    /// Record that interface `idx` just emitted an OGM at `now`, advancing its
    /// Trickle schedule (doubling the interval toward `i_max`).
    pub fn on_interface_emitted(&mut self, idx: usize, now: core::time::Duration) {
        self.batman.on_interface_emitted(idx, now);
    }

    /// Install (or replace) mesh interface `idx`'s keep-alive transmit
    /// schedule. `interval` of `None` disarms it (that interface never
    /// transmits keep-alives); `Some` arms a fixed-cadence heartbeat at that
    /// period, floored to [`MIN_KEEPALIVE_INTERVAL`] — a degenerate
    /// near-zero config value (e.g. an `interval_ms: 0` typo) would otherwise
    /// arm a `TrickleTimer` that fires on effectively every tick, flooding
    /// the link with heartbeats instead of failing loudly.
    pub fn configure_interface_keepalive(
        &mut self,
        idx: usize,
        interval: Option<core::time::Duration>,
        now: core::time::Duration,
    ) {
        let interval = interval.map(|iv| {
            if iv < MIN_KEEPALIVE_INTERVAL {
                warn!(
                    ?iv,
                    floor = ?MIN_KEEPALIVE_INTERVAL,
                    "keep-alive interval below floor, clamping"
                );
                MIN_KEEPALIVE_INTERVAL
            } else {
                iv
            }
        });
        self.batman
            .configure_interface_keepalive(idx, interval, now);
    }

    /// Time until the soonest interface is next due to emit a keep-alive, as
    /// of `now`.
    pub fn next_keepalive_after(&self, now: core::time::Duration) -> core::time::Duration {
        self.batman.next_keepalive_after(now)
    }

    /// How long until the soonest next-hop proof challenge falls due, or
    /// `None` when there is nothing to challenge (no unproven path through a
    /// neighbor whose key is held, or authentication off).
    ///
    /// The third deadline a driver's periodic arm sleeps on, alongside
    /// [`next_broadcast_after`](Self::next_broadcast_after) and
    /// [`next_keepalive_after`](Self::next_keepalive_after). Proof used to
    /// ride the OGM timer, which meant a newly discovered originator was not
    /// challenged until the next Trickle deadline — up to a full `i_max` on a
    /// mesh that has settled, during which it could carry no traffic.
    pub fn next_challenge_after(&self, now: core::time::Duration) -> Option<core::time::Duration> {
        if self.auth_locked() {
            return None;
        }
        let auth = self.auth.as_ref()?;
        if self.batman.route_question_due() {
            return Some(core::time::Duration::ZERO);
        }
        if auth
            .unheld_sender()
            .is_some_and(|m| self.batman.sender_challenge_due(now, m))
        {
            return Some(core::time::Duration::ZERO);
        }
        self.batman
            .next_challenge_after(now, |m| auth.has_live_key(m))
    }

    /// The index of the interface most overdue to emit a keep-alive as of
    /// `now`, or `None` when none is configured or due.
    pub fn due_keepalive_interface(&self, now: core::time::Duration) -> Option<usize> {
        self.batman.due_keepalive_interface(now)
    }

    /// Record that interface `idx` just emitted a keep-alive at `now`,
    /// advancing its fixed-cadence schedule.
    pub fn on_keepalive_emitted(&mut self, idx: usize, now: core::time::Duration) {
        self.batman.on_keepalive_emitted(idx, now);
    }

    /// The next hop to address a frame for `dest` to, or `None` if `dest`
    /// must not be dispatched to right now.
    ///
    /// Distinguishes the two reasons [`BatmanEngine::next_hop`] can return
    /// `None`: **no route known at all** — `dest` may be a direct, non-mesh
    /// peer (a plain device behind the TAP bridge that never runs BATMAN), so
    /// falling back to addressing it directly is the original, legitimate
    /// behavior — versus **a route is known, but nothing about it is
    /// currently provable** (no live path, or every path's neighbor is
    /// unproven or has lapsed). Conflating the two would address a frame
    /// directly to a destination that is not actually one hop away over
    /// whatever egress the (attacker-poisonable) link-quality table picks —
    /// exactly the interception the next-hop proof gate exists to close. See
    /// `docs/design/implemented/09-mesh-auth-gaps.md` §4.
    ///
    /// An open mesh has the second state too, while no path's neighbor has
    /// shown it hears this node (design 30).
    fn resolve_next_hop(&self, now: core::time::Duration, dest: Mac) -> Option<Mac> {
        if let Some(hop) = self.batman.next_hop(now, dest) {
            return Some(hop);
        }
        if self.batman.originator_table.contains_key(&dest) {
            return None;
        }
        Some(dest)
    }

    /// Wrap host data destined for `dest` in the appropriate BATMAN packet,
    /// ready to hand to a link.  A `dest` of [`MeshIdentifier::BROADCAST`]
    /// produces a flooded [`BatmanBroadcastPacket`] (e.g. for a host ARP);
    /// any other destination produces a [`BatmanUnicastPacket`] routed toward
    /// the best-known next hop.  Returns [`LocalSendError::BufferTooSmall`] if
    /// `payload` plus the header would not fit in `tx_buf`,
    /// [`LocalSendError::AuthLocked`] while
    /// [`auth_locked`](CentralRouter::auth_locked), or
    /// [`LocalSendError::RouteUnproven`] if a route to `dest` exists but no
    /// candidate next hop for it has proven itself, or
    /// [`LocalSendError::TxGated`] if this node tracks its traffic and the link
    /// it would leave on sends no data.
    ///
    /// [`MeshIdentifier::BROADCAST`]: interfaces::frame::MeshIdentifier::BROADCAST
    pub fn handle_local<'a>(
        &mut self,
        now: core::time::Duration,
        dest: Mac,
        payload: &[u8],
        tx_buf: &'a mut [u8],
    ) -> Result<LocalFrame<'a>, LocalSendError> {
        if self.auth_locked() {
            trace_drop("auth locked, suppressing local egress");
            return Err(LocalSendError::AuthLocked);
        }
        // Broadcast destinations are flooded, not routed to a next hop.
        if dest == Mac::BROADCAST {
            let header = BatmanBroadcastPacket {
                packet_type: BatmanPacketType::Bcast.as_u8(),
                version: BATMAN_VERSION,
                ttl: 50,
                seqno: self.batman.next_broadcast_seqno().to_be(),
                orig: self.batman.self_ident,
            };
            let header_size = core::mem::size_of::<BatmanBroadcastPacket>();
            let total_size = header_size + payload.len();
            if total_size > tx_buf.len() {
                self.note_oversize_drop();
                return Err(LocalSendError::BufferTooSmall);
            }
            tx_buf[..header_size].copy_from_slice(header.as_bytes());
            tx_buf[header_size..total_size].copy_from_slice(payload);
            return Ok(LocalFrame {
                dst: Mac::BROADCAST,
                protocol: ETH_P_BATMAN,
                payload: &tx_buf[..total_size],
                egress: None,
            });
        }

        // 1. Query BATMAN for the next-hop physical address
        self.batman.note_used(dest);
        let Some(next_hop) = self.resolve_next_hop(now, dest) else {
            trace!(?dest, "drop: route known but no proven next hop");
            return Err(LocalSendError::RouteUnproven);
        };
        // 2. A node that can track its traffic decides per link whether it does,
        // so it settles the interface here and has the shell send it there. A
        // second lookup could answer differently, and put tracked data on a
        // link that does not track, or the reverse.
        let egress = if self.tracks_own_traffic() && !dest.is_multicast() {
            match self.get_egress_interface(now, next_hop) {
                Some(EgressInterface::Interface(idx)) => Some(idx),
                Some(EgressInterface::All) | None => None,
            }
        } else {
            None
        };
        // The shell does not gate a frame that names its interface.
        let class = crate::class::TrafficClass::of_user_frame(payload);
        if egress.is_some_and(|idx| !self.gate_tx(idx, Some(BatmanPacketType::Unicast), class)) {
            trace_drop("tx gate disabled on egress link");
            return Err(LocalSendError::TxGated);
        }
        let link_tracks = egress.is_some_and(|idx| self.link_features(idx).track_data);
        // Bulk is dropped on purpose, here or on a relay; counted, it would
        // raise a delivery alarm about a good next hop (design 72 §3.4).
        let tracked = link_tracks && class.class != crate::class::TrafficClass::Bulk;
        if tracked {
            let Some(room) = tx_buf.len().checked_sub(self.tracked_header_len()) else {
                self.note_oversize_drop();
                return Err(LocalSendError::BufferTooSmall);
            };
            if payload.len() > room {
                self.note_oversize_drop();
                return Err(LocalSendError::BufferTooSmall);
            }
            // Last, so that no number is spent on a frame that is not sent.
            if let Some(len) = self.pack_tracked_data(now, dest, next_hop, payload, tx_buf) {
                return Ok(LocalFrame {
                    dst: next_hop,
                    protocol: ETH_P_BATMAN,
                    payload: &tx_buf[..len],
                    egress,
                });
            }
        }
        // 3. Build the Unicast Header
        let header = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest,
        };

        // 4. Allocate a deterministic transmission workspace on the stack
        let header_size = core::mem::size_of::<BatmanUnicastPacket>();
        let total_size = header_size + payload.len();

        if total_size > tx_buf.len() {
            self.note_oversize_drop();
            return Err(LocalSendError::BufferTooSmall);
        }

        // Pack the header and data sequentially into the scratchpad
        tx_buf[..header_size].copy_from_slice(header.as_bytes());
        tx_buf[header_size..total_size].copy_from_slice(payload);
        if egress.is_some() && !link_tracks {
            self.count_untracked(dest);
        }

        Ok(LocalFrame {
            dst: next_hop,
            protocol: ETH_P_BATMAN,
            payload: &tx_buf[..total_size],
            egress,
        })
    }

    /// Choose the egress interface for a frame addressed to `dest`.
    ///
    /// `dest` here is already the mac the caller has decided to address the
    /// frame to — a proof-gated next hop chosen by [`handle_local`]/
    /// [`handle_local_mcast`] (via [`resolve_next_hop`](Self::resolve_next_hop)),
    /// a deliberately-unproven one chosen by the cert-control plane (via
    /// [`next_hop_unproven_ok`](batman::BatmanEngine::next_hop_unproven_ok)),
    /// or a re-flood/reply the engine already routed. This function does not
    /// re-run the proof gate: *which* mac is trustworthy to address was the
    /// caller's decision; this is purely *which interface* reaches the mac it
    /// was given.
    ///
    /// Resolution order:
    /// 1. `BROADCAST` always returns [`EgressInterface::All`].
    /// 2. If `dest` is a neighbor this node has a link to, an interface that
    ///    link is on — never the interface of this node's *route* to `dest`
    ///    as an originator, which may run through another neighbor on another
    ///    medium (#190). Within that, the interface `dest` actually answered a
    ///    challenge on wins over the link-quality table's opinion — that table
    ///    is written on receipt, before any authentication verdict, so a
    ///    spoofed source address can steer it, while an answered challenge
    ///    cannot be faked by anyone without the pairwise key. Otherwise the
    ///    interface with the best EWMA link quality observed for `dest`
    ///    (preferring, on an open mesh, those it is verified on).
    /// 3. A `dest` with no link of its own is resolved through its next hop,
    ///    by step 2. This is a convenience for callers (the benches) that hold
    ///    only a remote originator's mac; it is *not* the originator-level
    ///    answer once `dest` is also a direct neighbour, because step 2 then
    ///    answers about `dest`'s own link. To ask where traffic *for* an
    ///    originator goes, use [`resolve_route`](Self::resolve_route).
    /// 4. If no link evidence exists yet, fall back to the legacy last-seen
    ///    [`IdentTable`] entry.
    ///
    /// [`handle_local`]: CentralRouter::handle_local
    /// [`handle_local_mcast`]: CentralRouter::handle_local_mcast
    #[tracing::instrument(skip(self))]
    pub fn get_egress_interface(
        &mut self,
        now: core::time::Duration,
        dest: Mac,
    ) -> Option<EgressInterface> {
        if dest == Mac::BROADCAST {
            return Some(EgressInterface::All);
        }

        // `dest` is the mac the frame is addressed to, so a link to it is the
        // answer. Translating a neighbor through its own next hop picks the
        // interface of the route *to* it, which can be another neighbor's on a
        // medium `dest` does not hear: the frame then leaves addressed to
        // `dest` where `dest` cannot receive it (#190).
        let iface = self.interface_to_neighbor(now, dest).or_else(|| {
            self.batman
                .next_hop(now, dest)
                .filter(|hop| *hop != dest)
                .and_then(|hop| self.interface_to_neighbor(now, hop))
        });
        if let Some(iface) = iface {
            return Some(EgressInterface::Interface(iface));
        }

        self.ident_table
            .get_egress_interface(dest)
            .map(EgressInterface::Interface)
    }

    /// The interface a frame addressed to one-hop `neighbor` should leave on,
    /// or `None` with no link evidence for it at all.
    ///
    /// The interface it actually answered a challenge on wins over the
    /// link-quality table's opinion. That table is written on receipt, before
    /// any authentication verdict, so a spoofed source address can steer it;
    /// an answered challenge cannot be faked by anyone without the pairwise
    /// key. Falls through when proof is not required (an unauthenticated mesh)
    /// or has lapsed.
    fn interface_to_neighbor(&self, now: core::time::Duration, neighbor: Mac) -> Option<usize> {
        self.batman
            .proven_interface(now, neighbor)
            .or_else(|| self.interface_toward(now, neighbor))
    }

    /// The best interface toward `neighbor` by liveness, speed and signal
    /// ([`best_interface_among`](LinkQualityTable::best_interface_among)),
    /// preferring, on an open mesh, those it has shown it hears us on: a
    /// stronger signal *from* it on another interface says nothing about
    /// whether our frames arrive there.
    fn interface_toward(&self, now: core::time::Duration, neighbor: Mac) -> Option<usize> {
        // Data goes nowhere on a link that sends none, so such a link is only
        // for a neighbor heard on no other.
        let heard = self.batman.verified_interfaces(neighbor);
        let verified = match heard & !self.batman.no_data_interfaces() {
            0 => heard,
            sends_data => sends_data,
        };
        // With auth on, this answers only for a neighbour that holds no proof,
        // from a table anyone can write by forging a source address. Speed
        // would let one forged frame on an unmeasured fast link win outright.
        let speed = |i| match self.auth {
            Some(_) => crate::link::LinkSpeed::Slow,
            None => self.link_speed(i),
        };
        let admit =
            |i: usize| verified == 0 || (i < u16::BITS as usize && verified & (1 << i) != 0);
        let best =
            self.link_quality
                .best_interface_among(Millis::from_duration(now), neighbor, |i| {
                    admit(i).then(|| EgressLink {
                        speed: speed(i),
                        i_max_ms: i_max_ms(self.batman.ogm_timers.get(i)),
                    })
                });
        if verified == 0 {
            return best;
        }
        // Verified where nothing was measured: it hears us on one interface and
        // we hear it on another.
        best.or(Some(verified.trailing_zeros() as usize))
    }

    /// How many neighbours this node hears but has no evidence hear it: the
    /// receiving end of a one-way link. Zero on an authenticated mesh.
    pub fn unverified_neighbor_count(&self) -> usize {
        self.batman.unverified_neighbors()
    }

    /// How many of this node's last OGMs `neighbor` echoed, as
    /// `(echoed, sent)`: how well the link to it works both ways, which its
    /// signal strength does not say. `None` when nothing is known, and always
    /// on an authenticated mesh. See [`BatmanEngine::echo_ratio`].
    pub fn echo_ratio(&self, neighbor: Mac) -> Option<(u8, u8)> {
        self.batman.echo_ratio(neighbor)
    }

    /// This node's own mesh address.
    pub fn self_ident(&self) -> Mac {
        self.batman.self_ident
    }

    /// Advance both of the router's clocks — the monotonic `now` every duration
    /// is measured on, and the `wall` posture every certificate validity window
    /// is judged under — and keep the routing engine's next-hop proofs in step
    /// with the key material that backs them.
    ///
    /// `wall` is a *posture*, not a reading: a shell that cannot vouch for an
    /// absolute time passes [`Clocked::Unknown`](wayfinder_auth::Clocked) and
    /// the node keeps routing, judging no validity window (design 20 §4.2).
    ///
    /// **The only correct way for a driver to set the auth clock.** Advancing
    /// it can evict a lapsed member's pairwise key, and a proof answered with
    /// that key must not outlive it: selection gates on the proof while the
    /// data plane gates on the key, so a disagreement between them is a route
    /// that reports healthy and drops every directed frame at dispatch
    /// (`docs/design/implemented/09-mesh-auth-gaps.md` §8.10). Reaching past
    /// this to `auth_mut().set_time(..)` advances one half and not the other,
    /// which is exactly how the defect arose.
    ///
    /// This is the seam the sweep has to be driven from: eviction happens in
    /// [`OgmAuth`](auth::OgmAuth) and the proofs live in the routing engine,
    /// whose crate does not depend on it — so the router, holding both, is the
    /// only place the two can be reconciled.
    ///
    /// A no-op when authentication is disabled: there is no clock to advance,
    /// and no key material to reconcile against. (A node that never enabled
    /// auth has the proof gate off; one that *dropped* auth on a
    /// self-revocation had `proven` cleared by the reset that came with it —
    /// the gate itself is never turned back off, so "the gate is off" would be
    /// the wrong reason to give.)
    ///
    /// Called on every pass of a driver loop — which on the tokio shell means
    /// every frame — so the reconciliation is gated on
    /// [`OgmAuth::key_generation`](auth::OgmAuth::key_generation) changing.
    /// Without that it would scan the proof table, with a neighbor-cache lookup
    /// per entry, on a hot path, to discover that nothing had been evicted.
    pub fn set_auth_time(&mut self, now: core::time::Duration, wall: wayfinder_auth::Clocked) {
        let Some(auth) = self.auth.as_mut() else {
            return;
        };
        auth.set_time(now, wall);
        // A key must outlast the proof answered with it, or a full cache takes
        // a route the engine still thinks is good. Set on every pass because
        // the OGM schedule behind it can change at run time.
        auth.set_key_hold(self.batman.proof_lifetime());
        if !wall.judges_windows() {
            // A credentialed node judging no validity window is a *supported*
            // running state under design 20 §4.2 — it routes, and its clocked
            // peers enforce expiry on its behalf (§5.1). It is also invisible:
            // the node looks, and is, healthy as a router while passive
            // revocation-by-expiry is switched off on it. This is how a board
            // with no debug probe attached says so.
            //
            // Raised on every pass rather than on a transition. The board
            // coalesces on `(kind, subject)`, so a repeat advances the row's
            // window and count instead of adding one, and only a `New` or
            // `Escalated` transition mirrors a log line — so a per-pass raise
            // does not flood the ring.
            //
            // **Nothing clears this, deliberately.** The board latches
            // (`AlarmBoard::clear`'s doc: a stale row stays, and that is the
            // point), and a snapshot is stamped with the reader's `now_ms`, so
            // a row whose `last` has stopped advancing is already
            // distinguishable from a live one. Clearing from here would also be
            // wrong rather than merely unnecessary: `wayfinder-driver` raises
            // this same `(kind, Subject::None)` for an entirely different
            // condition — a host whose NTP is undisciplined — and this call
            // runs on every frame of that driver's loop, so a clear here would
            // silently retire the host's alarm as fast as it could raise it.
            wayfinder_alarm::alarm!(
                wayfinder_alarm::Severity::Warning,
                wayfinder_alarm::AlarmKind::ClockUnsynchronized,
                wayfinder_alarm::Subject::None,
                "state=unanchored; certificate validity windows are not being judged"
            );
        }
        // Re-borrowed immutably: the sweep reads the key cache while writing
        // the engine, and they are disjoint fields.
        let auth = &*auth;
        let generation = auth.key_generation();
        if generation == self.swept_key_generation {
            return;
        }
        self.batman.retain_proven(now, |mac| auth.has_live_key(mac));
        self.swept_key_generation = generation;
    }

    /// The clock posture this router is currently judging certificate validity
    /// windows under, or `None` when authentication is off and it judges none.
    ///
    /// Read from the auth state rather than from whatever supplied the clock,
    /// so an operator-facing report and the check it describes cannot disagree:
    /// this is the very value `verify_cert` is handed.
    pub fn auth_wall(&self) -> Option<wayfinder_auth::Clocked> {
        self.auth.as_ref().map(|auth| auth.wall())
    }

    /// Whether `neighbor` currently holds a valid next-hop proof as of `now`.
    ///
    /// Surfaced for observability: the management API reports it per path, so
    /// an operator can tell a candidate still being challenged from a genuinely
    /// unreachable one. Always `true` on an unauthenticated mesh.
    pub fn proof_current(&self, now: core::time::Duration, neighbor: Mac) -> bool {
        self.batman.proof_current(now, neighbor)
    }

    /// Iterate every known originator record.  The originator table is keyed by
    /// MAC for O(1) lookup, so this yields the records in no particular order;
    /// use [`originator_count`](Self::originator_count) for the count.
    pub fn originator_table(&self) -> impl Iterator<Item = &batman::OriginatorRecord> + '_ {
        self.batman.originator_table.values()
    }

    /// The number of originators currently known — O(1).
    pub fn originator_count(&self) -> usize {
        self.batman.originator_table.len()
    }

    /// `(used, capacity)` of the originator (routing) table — how full the
    /// fixed-capacity routing table is.  At capacity the originator that
    /// has gone longest without carrying traffic is evicted to admit a new one.
    ///
    /// The capacity is **this router's** `ORIGINATORS`, not
    /// [`ORIGINATOR_CAPACITY`]. It used to be the latter, which made every
    /// gauge on a profiled node report a gateway's numbers — an ESP32 built
    /// for 32 originators answered `GetMetrics` with `0/128`. A constrained
    /// node is the one this metric exists for, so reading the crate default
    /// understated occupancy by exactly the factor that mattered.
    pub fn originator_occupancy(&self) -> (usize, usize) {
        (self.batman.originator_table.len(), ORIGINATORS)
    }

    /// `(used, capacity)` of the broadcast-deduplication table (one entry per
    /// originator whose flooded broadcasts we've seen).  Bounded by
    /// [`ORIGINATOR_CAPACITY`]; at capacity the least-recently-updated entry is
    /// evicted to admit a new originator.
    ///
    /// Reads as a high-water mark rather than a live gauge: nothing ages an
    /// entry out, so once this reaches capacity it stays there. In particular a
    /// full table no longer means broadcasts are being dropped — it did before
    /// eviction was added.
    pub fn broadcast_dedup_occupancy(&self) -> (usize, usize) {
        (self.batman.broadcast_seqno.len(), ORIGINATORS)
    }

    /// `(used, capacity)` of the locally-joined multicast group table — groups
    /// this node announces in its OGMs.
    pub fn local_mcast_occupancy(&self) -> (usize, usize) {
        (self.batman.local_mcast.len(), LOCAL_MCAST)
    }

    /// `(used, capacity)` of the learned multicast-membership table —
    /// `(group, remote listener)` pairs learned from other nodes' OGMs.
    pub fn mcast_member_occupancy(&self) -> (usize, usize) {
        (self.batman.mcast_members.len(), MCAST_MEMBERS)
    }

    /// The number of distinct directly-reachable (one-hop) neighbours: known
    /// originators whose best path is the originator itself (next hop equals the
    /// destination).  A subset of [`originator_count`](Self::originator_count)
    /// that excludes nodes only reachable through a relay.
    pub fn neighbor_count(&self) -> usize {
        self.batman
            .originator_table
            .values()
            .filter(|r| r.best_next_hop == Some(r.neighbor_ident))
            .count()
    }

    /// Borrow the link-quality table for inspection.  Read-only mirror of
    /// the structure the data plane mutates on every received frame.
    pub fn link_quality_records(&self) -> &[LinkQualityRecord<Mac>] {
        self.link_quality.records()
    }

    /// Snapshot of every neighbor this router has heard at least one
    /// keep-alive from, evaluated as of `now`. No particular order.
    pub fn keepalive_table(
        &self,
        now: core::time::Duration,
    ) -> impl Iterator<Item = KeepAliveEntry> + '_ {
        self.batman.keepalive.iter().map(move |(neighbor, stats)| {
            let neighbor = *neighbor;
            KeepAliveEntry {
                neighbor,
                ms_since_last_heard: u64::from(
                    interfaces::time::Millis::from_duration(now).elapsed_since(stats.last_heard),
                ),
                interval_estimate_ms: u64::from(stats.interval_estimate_ms),
                missed: self.batman.keepalive_missed(now, neighbor),
            }
        })
    }

    /// Fold `bytes` of one received link frame, observed at `now`, into
    /// interface `idx`'s receive-rate estimate.
    ///
    /// Called automatically from [`handle_frame_with_metrics`] for every frame
    /// that arrives, so the normal receive path needs no extra wiring.  It is
    /// `pub` so an embedded loop that ingests frames through some other path can
    /// still keep the ingress rate truthful.  A no-op for `idx >=
    /// ``INTERFACES`.
    ///
    /// [`handle_frame_with_metrics`]: CentralRouter::handle_frame_with_metrics
    pub fn record_rx(&mut self, idx: usize, bytes: usize, now: Duration) {
        if let Some(e) = self.rx_rates.get_mut(idx) {
            e.observe(now, bytes);
            self.touch_iface(idx);
        }
    }

    /// Fold `bytes` of one transmitted link frame, sent at `now`, into interface
    /// `idx`'s transmit-rate estimate.
    ///
    /// Unlike the receive path, the router does not perform the transmit itself
    /// — the host or embedded I/O layer does, after the router has chosen the
    /// egress via [`get_egress_interface`].  That layer calls this once per
    /// physical send (a broadcast that floods N interfaces counts on each),
    /// keeping the rate estimate inside the routing core where the management
    /// API can read it.  A no-op for `idx >= ``INTERFACES`.
    ///
    /// [`get_egress_interface`]: CentralRouter::get_egress_interface
    pub fn record_tx(&mut self, idx: usize, bytes: usize, now: Duration) {
        if let Some(e) = self.tx_rates.get_mut(idx) {
            e.observe(now, bytes);
            self.tx_drops[idx].note(Millis::from_duration(now), None);
            self.touch_iface(idx);
        }
    }

    /// Record that interface `idx` did not send a frame it was given at `now`,
    /// the counterpart of [`record_tx`](Self::record_tx) for a send that failed.
    ///
    /// Returns whether the link now drops a large share of its frames for that
    /// reason, so a caller can tell a passing failure from a lasting one. A
    /// no-op returning `false` for `idx >= INTERFACES`.
    pub fn record_tx_drop(&mut self, idx: usize, drop: load::TxDrop, now: Duration) -> bool {
        let Some(drops) = self.tx_drops.get_mut(idx) else {
            return false;
        };
        let persistent = drops.note(Millis::from_duration(now), Some(drop));
        self.touch_iface(idx);
        persistent
    }

    /// What interface `idx` has failed to send, as of `now`. `None` for
    /// `idx >= `[`num_interfaces`](Self::num_interfaces).
    pub fn interface_tx_drops(&self, idx: usize, now: Duration) -> Option<load::InterfaceTxDrops> {
        (idx < self.iface_count).then(|| self.tx_drops[idx].read(Millis::from_duration(now)))
    }

    /// Record one pass of a driver that stages outgoing frames in a fixed
    /// buffer: how many it `accepted`, and how many it `refused` for being full.
    ///
    /// Returns whether a large share of recent passes now refuse something.
    pub fn record_staged(&mut self, accepted: usize, refused: usize) -> bool {
        // One event for the pass and not one per frame: a one-radio board has
        // room for one frame, so a single ordinary burst refuses several.
        if accepted > 0 || refused > 0 {
            self.staging_share.note(refused > 0);
        }
        self.staging_drops = self
            .staging_drops
            .saturating_add(u32::try_from(refused).unwrap_or(u32::MAX));
        refused > 0 && self.staging_share.is_high()
    }

    /// Raise an alarm if one of the engine's tables has run out of room since
    /// the last call.
    fn report_full_table(&mut self) {
        if let Some(table) = self.batman.take_table_full() {
            let severity = match table {
                // Costs at worst a repeated broadcast.
                batman::FullTable::BroadcastDedup => Severity::Info,
                _ => Severity::Warning,
            };
            load::report_full_table(severity, table.name());
        }
    }

    /// Frames refused because the outgoing buffer was full, since startup.
    /// Saturates.
    ///
    /// Counted for the node and not per interface, because one buffer serves
    /// every link. Always zero on a host, whose buffer grows. A multicast that
    /// was refused as one frame and then again as separate copies counts each
    /// refusal.
    pub fn staging_drops(&self) -> u32 {
        self.staging_drops
    }

    /// Number of interfaces the router is tracking throughput for — those
    /// configured for OGM emission or having carried traffic.  Indices `0..`
    /// this value are valid arguments to [`interface_throughput`].
    ///
    /// [`interface_throughput`]: CentralRouter::interface_throughput
    pub fn num_interfaces(&self) -> usize {
        self.iface_count
    }

    /// The smoothed throughput of interface `idx`, evaluated as of `now` so an
    /// idle interface reads as a decaying rather than stale rate.  Returns
    /// `None` for `idx >= `[`num_interfaces`].  Indices line up with the
    /// OGM-schedule and link-quality views; sum across all interfaces for the
    /// node-wide rate.
    ///
    /// [`num_interfaces`]: CentralRouter::num_interfaces
    pub fn interface_throughput(&self, idx: usize, now: Duration) -> Option<InterfaceThroughput> {
        if idx >= self.iface_count {
            return None;
        }
        let (rx_bps, rx_fps) = self.rx_rates[idx].rate(now);
        let (tx_bps, tx_fps) = self.tx_rates[idx].rate(now);
        Some(InterfaceThroughput {
            rx_bps,
            rx_fps,
            tx_bps,
            tx_fps,
        })
    }

    /// Note that interface `idx` exists, widening the range
    /// [`interface_throughput`] reports over.  Saturates at `INTERFACES`.
    ///
    /// [`interface_throughput`]: CentralRouter::interface_throughput
    fn touch_iface(&mut self, idx: usize) {
        if idx < INTERFACES {
            self.iface_count = self.iface_count.max(idx + 1);
        }
    }

    /// Snapshot the per-interface adaptive OGM emission schedule: each
    /// interface's current publish interval and the `i_min`/`i_max` bounds it
    /// backs off between.  Yields one entry per configured interface in
    /// registration order; backs the management-API `GetOgmSchedule` request.
    pub fn ogm_schedule(&self) -> impl Iterator<Item = batman::OgmScheduleEntry> + '_ {
        self.batman.ogm_schedule()
    }

    /// Read-only equivalent of [`handle_local`] + [`get_egress_interface`]:
    /// returns the next-hop neighbor and the egress decision that *would*
    /// be made for a packet to `dest` right now, without mutating any
    /// router state.  Used to back the management-API `ResolveRoute`
    /// request.
    ///
    /// `next_hop` mirrors [`resolve_next_hop`](Self::resolve_next_hop)'s
    /// fallback used inside [`handle_local`] — when no route to `dest` is
    /// known at all, the router will try to reach `dest` directly, so this
    /// still names `dest` itself.
    ///
    /// The egress value is `None` when no link-quality or last-seen
    /// information exists for the destination, *or* when a route is known
    /// but no candidate next hop for it has proven itself — in either state
    /// the data plane has nothing it may transmit on.
    ///
    /// [`handle_local`]: CentralRouter::handle_local
    /// [`get_egress_interface`]: CentralRouter::get_egress_interface
    pub fn resolve_route(
        &self,
        now: core::time::Duration,
        dest: Mac,
    ) -> (Mac, Option<EgressInterface>) {
        if dest == Mac::BROADCAST {
            return (Mac::BROADCAST, Some(EgressInterface::All));
        }

        let next_hop = self.resolve_next_hop(now, dest);
        // The same per-neighbour resolution dispatch uses for a frame addressed
        // to `hop`, so the report cannot name a link the traffic does not take.
        let egress = next_hop.and_then(|hop| {
            self.interface_to_neighbor(now, hop)
                .or_else(|| self.ident_table.peek_egress_interface(dest))
                .map(EgressInterface::Interface)
        });

        (next_hop.unwrap_or(dest), egress)
    }
}

#[cfg(test)]
mod route_report_matches_dispatch {
    use super::*;
    use batman::wire::BatmanOgmPacket;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// A node with two interfaces on one segment hears its own frames. They
    /// must not take a neighbor's place in a full link-quality table (wf-wisb).
    #[test]
    fn hearing_our_own_frame_evicts_no_neighbor() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        let full = link_quality::LINK_QUALITY_CAPACITY;
        for n in 0..full {
            learn_route_via(&mut router, 0, mac(2 + n as u8), mac(2 + n as u8));
        }
        assert_eq!(router.link_quality_records().len(), full, "full");

        let mut tx = [0u8; 256];
        let sent = router
            .handle_local(core::time::Duration::ZERO, Mac::BROADCAST, b"hi", &mut tx)
            .unwrap();
        let echo = frame_bytes(sent.dst, mac(1), sent.payload);
        let frame = LinkFrame::ref_from_bytes(&echo).unwrap();
        let mut tx = [0u8; 256];
        router.handle_frame(core::time::Duration::ZERO, 1, frame, &mut tx, &mut ());

        let rows = router.link_quality_records();
        assert!(rows.iter().all(|r| r.neighbor != mac(1)), "a row for us");
        assert_eq!(rows.len(), full, "a neighbor lost its row");
        let (_, rx_fps) = router.rx_rates[1].rate(core::time::Duration::from_secs(1));
        assert!(rx_fps > 0.0, "it still used the air");
    }

    /// A frame stamped with our own address did not come from a neighbor, so
    /// nothing in it reaches the host or is sent on.
    #[test]
    fn a_frame_stamped_with_our_own_address_is_dropped() {
        let mut sender: CentralRouter = CentralRouter::new(mac(2));
        for dest in [mac(1), Mac::BROADCAST] {
            let mut tx = [0u8; 256];
            let sent = sender
                .handle_local(core::time::Duration::ZERO, dest, b"hi", &mut tx)
                .unwrap();
            for (src, accepted) in [(mac(2), true), (mac(1), false)] {
                let mut router: CentralRouter = CentralRouter::new(mac(1));
                let bytes = frame_bytes(sent.dst, src, sent.payload);
                let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
                let mut tx = [0u8; 256];
                let rx =
                    router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());
                assert_eq!(
                    rx.deliver_local.is_some(),
                    accepted,
                    "{dest:?} from {src:?}"
                );
                assert!(accepted || rx.forward.is_none(), "{dest:?} sent on");
            }
        }
    }

    /// `[dst][src][proto BE][payload]`, as a link hands it over.
    fn frame_bytes(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(dst.as_bytes());
        bytes.extend_from_slice(src.as_bytes());
        bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    /// Feed `router`, on `iface`, an OGM originated by `orig` and relayed by
    /// `via`, so `via` becomes the next hop toward `orig`.
    fn learn_route_via(router: &mut CentralRouter, iface: usize, orig: Mac, via: Mac) {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 1u32.to_be(),
            orig,
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(Mac::BROADCAST.as_bytes());
        bytes.extend_from_slice(via.as_bytes());
        bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        bytes.extend_from_slice(ogm.as_bytes());
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        router.batman.note_exempt(via, iface);
        router.handle_frame(core::time::Duration::ZERO, iface, frame, &mut tx, &mut ());
    }

    /// A node's own packets keep a route in a full table, as relayed ones do
    /// (wf-4s5x): the one node it has not sent to makes room.
    #[test]
    fn a_full_table_keeps_the_routes_we_send_on() {
        let far = |n: u8| Mac([0, 0, 0, 0, 1, n]);
        // Every row is heard at the same moment, so two different idle nodes
        // show that being idle decides, not the table's order.
        for idle in [0, 127] {
            let mut router: CentralRouter = CentralRouter::new(mac(1));
            for n in 0..128 {
                learn_route_via(&mut router, 0, far(n), mac(2));
            }
            assert_eq!(router.batman.originator_table.len(), 128, "full");
            let mut tx = [0u8; 256];
            for n in (0..128).filter(|&n| n != idle) {
                router
                    .handle_local(core::time::Duration::ZERO, far(n), b"hi", &mut tx)
                    .unwrap();
            }

            learn_route_via(&mut router, 0, far(200), mac(2));

            assert!(!router.batman.originator_table.contains_key(&far(idle)));
            assert_eq!(router.batman.originator_table.len(), 128);
        }
    }

    /// The listeners a node multicasts to keep their routes as well: the source
    /// of a multicast is using each listener's route (wf-4s5x).
    #[test]
    fn a_full_table_keeps_the_listeners_we_multicast_to() {
        let far = |n: u8| Mac([0, 0, 0, 0, 1, n]);
        for idle in [0, 127] {
            let mut router: CentralRouter = CentralRouter::new(mac(1));
            for n in 0..128 {
                learn_route_via(&mut router, 0, far(n), mac(2));
            }
            assert_eq!(router.batman.originator_table.len(), 128, "full");
            let listeners: Vec<Mac> = (0..128).filter(|&n| n != idle).map(far).collect();
            let mut tx = [0u8; 256];
            for dests in listeners.chunks(MAX_MCAST_DESTS) {
                let mut out = crate::mcast_forwarding::Collect::default();
                router
                    .handle_local_mcast(core::time::Duration::ZERO, dests, b"hi", &mut tx, &mut out)
                    .unwrap();
            }

            learn_route_via(&mut router, 0, far(200), mac(2));

            assert!(!router.batman.originator_table.contains_key(&far(idle)));
            assert_eq!(router.batman.originator_table.len(), 128);
        }
    }

    /// `resolve_route` (the management API's `ResolveRoute`, and the sim's
    /// `route_via`) must name the interface dispatch actually sends on. On an
    /// authenticated mesh that is the interface the next hop *proved* itself
    /// on, which wins over where its OGMs were heard; a route report that
    /// reads only the link-quality table names a link the traffic does not
    /// take (#190 review).
    #[test]
    fn route_report_names_the_interface_the_next_hop_proved_itself_on() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        let (y, d) = (mac(10), mac(20));
        let now = core::time::Duration::ZERO;
        // y's OGMs, and d's relayed through y, are heard on interface 0...
        learn_route_via(&mut router, 0, d, y);
        // ...but y answered its challenge on interface 1.
        router.batman.set_require_proof(true);
        router.batman.note_proven(now, y, 1);

        assert_eq!(
            router.batman.next_hop(now, d),
            Some(y),
            "precondition: d is reached through y"
        );
        let dispatch = router.get_egress_interface(now, y);
        assert_eq!(
            dispatch,
            Some(EgressInterface::Interface(1)),
            "precondition: a frame addressed to y leaves where y proved itself"
        );
        assert_eq!(
            router.resolve_route(now, d),
            (y, dispatch),
            "the route report must name the interface dispatch sends d's traffic on"
        );
    }
}

#[cfg(test)]
mod cp2_local_delivery {
    use super::*;
    use batman::wire::BatmanBroadcastPacket;
    use batman::wire::BatmanUnicastPacket;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    // Stand-in for an inner host frame (e.g. an IP packet inside an Ethernet
    // frame) that rides across the mesh and must be delivered to the TAP.
    const INNER: &[u8] = &[0x45, 0x00, 0x00, 0x1c, 0xde, 0xad];

    /// Map a compact `u8` test identifier to a full MAC address.
    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// Serialise a `LinkFrame`, Ethernet-shaped: `[dst][src][proto BE][payload]`.
    fn link_frame_bytes(src: u8, dst: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(mac(dst).as_bytes());
        v.extend_from_slice(mac(src).as_bytes());
        v.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// A unicast packet addressed to us must surface its inner payload for
    /// local delivery (to the TAP) and produce no mesh forward.
    #[test]
    fn unicast_for_self_delivers_locally() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let mut payload = Vec::new();
        let hdr = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(INNER);

        let bytes = link_frame_bytes(2, 1, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut tx = [0u8; 256];
        let outcome = router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());

        assert_eq!(outcome.deliver_local, Some(INNER));
        assert!(outcome.forward.is_none());
    }

    /// A fresh broadcast must be both delivered to the local TAP and
    /// re-flooded (with a decremented TTL) onto the mesh.
    #[test]
    fn broadcast_delivers_locally_and_refloods() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let mut payload = Vec::new();
        let hdr = BatmanBroadcastPacket {
            packet_type: BatmanPacketType::Bcast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            seqno: 7u32.to_be(),
            orig: mac(2),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(INNER);

        let bytes = link_frame_bytes(2, 0xff, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut tx = [0u8; 256];
        let outcome = router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());

        // Delivered to the local TAP ...
        assert_eq!(outcome.deliver_local, Some(INNER));
        // ... and re-flooded to neighbours.
        let fwd = outcome.forward.expect("expected a re-flood frame");
        assert_eq!(fwd.dst, Mac::BROADCAST);
        assert_eq!(fwd.protocol, ETH_P_BATMAN);
        let (out, rest) = BatmanBroadcastPacket::ref_from_prefix(fwd.payload).unwrap();
        assert_eq!(out.ttl, 49);
        assert_eq!(&rest[..INNER.len()], INNER);
    }

    /// A broadcast that needs re-flooding, but whose re-flood doesn't fit the
    /// egress `tx` buffer (e.g. arrived on a large-MTU link, being relayed out
    /// a smaller one), must still deliver locally, must not forward anything,
    /// and must not panic — and the drop must be counted so an operator can
    /// see the MTU mismatch, distinct from `oversize_drops` (which only counts
    /// locally originated frames).
    #[test]
    fn broadcast_reflood_oversize_is_counted_not_panicked() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let mut payload = Vec::new();
        let hdr = BatmanBroadcastPacket {
            packet_type: BatmanPacketType::Bcast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            seqno: 7u32.to_be(),
            orig: mac(2),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(INNER);

        let bytes = link_frame_bytes(2, 0xff, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        // Room for the fixed broadcast header only; no room for INNER.
        let header_size = core::mem::size_of::<BatmanBroadcastPacket>();
        let mut tx = vec![0u8; header_size];
        let outcome = router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());

        assert_eq!(outcome.deliver_local, Some(INNER)); // still delivered locally
        assert!(outcome.forward.is_none()); // but not re-flooded
        assert_eq!(router.relay_oversize_drops(), 1);
        assert_eq!(router.oversize_drops(), 0); // distinct counter, untouched
    }

    /// Local egress: a host frame addressed to the broadcast Ident must be
    /// wrapped in a BatmanBroadcastPacket (not a unicast) so it floods.
    #[test]
    fn local_broadcast_frame_is_wrapped_as_broadcast() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let mut tx = [0u8; 256];
        let out = router
            .handle_local(Duration::ZERO, Mac::BROADCAST, INNER, &mut tx)
            .expect("broadcast packet should build");

        assert_eq!(out.dst, Mac::BROADCAST);
        assert_eq!(out.protocol, ETH_P_BATMAN);
        let (hdr, rest) = BatmanBroadcastPacket::ref_from_prefix(out.payload).unwrap();
        assert_eq!(hdr.packet_type, BatmanPacketType::Bcast.as_u8());
        assert_eq!(hdr.orig, mac(1)); // our own ident
        assert!(hdr.ttl > 1);
        assert_eq!(&rest[..INNER.len()], INNER);
    }
}

#[cfg(test)]
mod cert_control_delivery {
    //! Lazy-cert-distribution control packets (`BatmanPacketType::CertReq` /
    //! `BatmanPacketType::CertReply`) are routed like a unicast, but must never leak to
    //! the local host/TAP the way an ordinary unicast's inner payload does —
    //! they are consumed internally by the router's auth state
    //! (`ingest_cert_reply`/`verify_cert_request`, exercised for real in
    //! `mod cert_responder` below). This module only checks the routing/
    //! non-leak contract in isolation.

    use super::*;
    use batman::wire::BatmanCertReplyPacket;
    use batman::wire::BatmanCertReqPacket;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn link_frame_bytes(src: u8, dst: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(mac(dst).as_bytes());
        v.extend_from_slice(mac(src).as_bytes());
        v.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// A `CertReq` addressed to us reaches local delivery at the engine layer
    /// (`RoutingAction::DeliverLocal`) but must not be surfaced to the host —
    /// unlike a unicast, `deliver_local` must stay `None`.
    #[test]
    fn cert_req_for_self_is_not_delivered_to_host() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let mut payload = Vec::new();
        let hdr = BatmanCertReqPacket {
            packet_type: BatmanPacketType::CertReq.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(b"requester cert + sig");

        let bytes = link_frame_bytes(2, 1, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut tx = [0u8; 256];
        let outcome = router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());

        assert!(
            outcome.deliver_local.is_none(),
            "cert-control payloads must never reach the host TAP"
        );
        assert!(outcome.forward.is_none());
    }

    /// A `CertReply` addressed to us is likewise not surfaced to the host.
    #[test]
    fn cert_reply_for_self_is_not_delivered_to_host() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let mut payload = Vec::new();
        let hdr = BatmanCertReplyPacket {
            packet_type: BatmanPacketType::CertReply.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(b"the requested cert");

        let bytes = link_frame_bytes(2, 1, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut tx = [0u8; 256];
        let outcome = router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());

        assert!(outcome.deliver_local.is_none());
        assert!(outcome.forward.is_none());
    }

    /// A `CertReq` not addressed to us is still relayed toward the next hop,
    /// exactly like an ordinary unicast — only local delivery is special-cased.
    #[test]
    fn cert_req_for_other_node_is_still_forwarded() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        // Not about link symmetry (design 30).
        router.batman.note_exempt(Mac([0, 0, 0, 0, 0, 2]), 0);

        // Learn a route to node 5 via node 2 (a bare OGM is enough with auth
        // disabled).
        let ogm_hdr_len = core::mem::size_of::<batman::wire::BatmanOgmPacket>();
        let mut ogm_payload = vec![0u8; ogm_hdr_len];
        let ogm = batman::wire::BatmanOgmPacket {
            packet_type: batman::wire::BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 1u32.to_be(),
            orig: mac(5),
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        ogm_payload.copy_from_slice(ogm.as_bytes());
        let ogm_bytes = link_frame_bytes(2, 0xff, &ogm_payload);
        let ogm_frame = LinkFrame::ref_from_bytes(&ogm_bytes).unwrap();
        let mut tx = [0u8; 256];
        router.handle_frame(core::time::Duration::ZERO, 0, ogm_frame, &mut tx, &mut ());

        let mut payload = Vec::new();
        let hdr = BatmanCertReqPacket {
            packet_type: BatmanPacketType::CertReq.as_u8(),
            version: BATMAN_VERSION,
            ttl: 10,
            dest: mac(5),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(b"cert body");

        let bytes = link_frame_bytes(3, 1, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut tx = [0u8; 256];
        let outcome = router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());

        let fwd = outcome.forward.expect("expected a relay toward node 5");
        assert_eq!(fwd.dst, mac(2)); // next hop toward node 5
        let (fwd_hdr, rest) = BatmanCertReqPacket::ref_from_prefix(fwd.payload).unwrap();
        assert_eq!(fwd_hdr.ttl, 9);
        assert_eq!(&rest[..b"cert body".len()], b"cert body");
        assert!(outcome.deliver_local.is_none());
    }
}

#[cfg(test)]
mod overheard_frames {
    //! A shared medium hands up every frame in range, so an open-mesh router
    //! sees directed frames addressed to other hops. These pin which of them
    //! it must leave alone (relaying one is a storm) and which must still be
    //! processed whatever their link `dst`.

    use super::*;
    use batman::wire::BatmanCertReqPacket;
    use batman::wire::BatmanOgmPacket;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::IntoBytes;

    const INNER: &[u8] = b"payload";

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn frame_bytes(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(dst.as_bytes());
        v.extend_from_slice(src.as_bytes());
        v.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// Router `mac(1)` with a route to `mac(5)` through `mac(2)`.
    fn router_with_route_to_5() -> CentralRouter {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        for n in [mac(2), mac(3), mac(5)] {
            router.batman.note_exempt(n, 0);
        }
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 1u32.to_be(),
            orig: mac(5),
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        let bytes = frame_bytes(Mac::BROADCAST, mac(2), ogm.as_bytes());
        let mut tx = [0u8; 256];
        router.handle_frame(
            core::time::Duration::ZERO,
            0,
            LinkFrame::ref_from_bytes(&bytes).unwrap(),
            &mut tx,
            &mut (),
        );
        router
    }

    fn unicast_to(dest: Mac) -> Vec<u8> {
        let hdr = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 10,
            dest,
        };
        let mut payload = hdr.as_bytes().to_vec();
        payload.extend_from_slice(INNER);
        payload
    }

    fn handle<'rx, 'tx>(
        router: &mut CentralRouter,
        bytes: &'rx [u8],
        tx: &'tx mut [u8],
    ) -> RxOutcome<'rx, 'tx> {
        router.handle_frame(
            core::time::Duration::ZERO,
            0,
            LinkFrame::ref_from_bytes(bytes).unwrap(),
            tx,
            &mut (),
        )
    }

    #[test]
    fn an_overheard_unicast_for_another_hop_is_neither_relayed_nor_delivered() {
        let mut router = router_with_route_to_5();
        let bytes = frame_bytes(mac(9), mac(3), &unicast_to(mac(5)));
        let mut tx = [0u8; 256];
        let outcome = handle(&mut router, &bytes, &mut tx);
        assert!(outcome.forward.is_none());
        assert!(outcome.deliver_local.is_none());
    }

    #[test]
    fn the_same_unicast_addressed_to_this_hop_is_relayed() {
        let mut router = router_with_route_to_5();
        let bytes = frame_bytes(mac(1), mac(3), &unicast_to(mac(5)));
        let mut tx = [0u8; 256];
        let outcome = handle(&mut router, &bytes, &mut tx);
        assert_eq!(outcome.forward.expect("relayed toward 5").dst, mac(2));
    }

    #[test]
    fn a_directed_control_frame_for_another_hop_is_dropped_too() {
        let mut router = router_with_route_to_5();
        let hdr = BatmanCertReqPacket {
            packet_type: BatmanPacketType::CertReq.as_u8(),
            version: BATMAN_VERSION,
            ttl: 10,
            dest: mac(5),
        };
        let bytes = frame_bytes(mac(9), mac(3), hdr.as_bytes());
        let mut tx = [0u8; 256];
        assert!(handle(&mut router, &bytes, &mut tx).forward.is_none());
    }

    /// A group link `dst` is not "another hop": a multicast-capable medium
    /// may carry a directed frame under one, and it must still be read.
    #[test]
    fn a_unicast_under_a_group_link_dst_is_still_delivered() {
        let mut router = router_with_route_to_5();
        let group = Mac([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);
        let bytes = frame_bytes(group, mac(3), &unicast_to(mac(1)));
        let mut tx = [0u8; 256];
        assert_eq!(
            handle(&mut router, &bytes, &mut tx).deliver_local,
            Some(INNER)
        );
    }

    /// A sub-type this build does not know carries no hop limit it could read,
    /// so forwarding one can only loop: on a shared segment every member that
    /// overhears a copy re-sends it. It is not relayed, whoever it names.
    #[test]
    fn an_unknown_sub_type_is_never_forwarded() {
        let mut router = router_with_route_to_5();
        for dst in [mac(5), mac(2), Mac::BROADCAST] {
            let bytes = frame_bytes(dst, mac(3), &[0x7e, BATMAN_VERSION, 0, 0]);
            let mut tx = [0u8; 256];
            assert!(
                handle(&mut router, &bytes, &mut tx).forward.is_none(),
                "forwarded one naming {dst:?}"
            );
        }
    }

    /// Nor is it handed to the host: without knowing the header there is no
    /// inner frame to find, and the whole packet would arrive as Ethernet.
    #[test]
    fn an_unknown_sub_type_is_never_delivered_to_the_host() {
        let mut router = router_with_route_to_5();
        let bytes = frame_bytes(mac(1), mac(3), &[0x7e, BATMAN_VERSION, 0, 0]);
        let mut tx = [0u8; 256];
        assert!(handle(&mut router, &bytes, &mut tx).deliver_local.is_none());
    }
}

#[cfg(test)]
mod cert_control_rates_without_auth {
    //! The cert-distribution send rates now live with the exchange that emits
    //! them ([`auth::OgmAuth`]) rather than on the router, which makes them
    //! unreachable on a node that has no auth state at all.
    //!
    //! Zero is the right answer there and not a gap — an unauthenticated node
    //! never sends a `CertReq` or a `CertReply` — but it is a *different* answer
    //! from the one a router-owned estimator gave, so it is pinned here.

    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// Both rates read zero, at the first instant and later, on a router with
    /// no credential installed.
    #[test]
    fn a_router_without_auth_reports_no_cert_control_traffic() {
        let router = CentralRouter::new(mac(1));
        for now in [Duration::ZERO, Duration::from_secs(60)] {
            assert_eq!(router.cert_req_tx_rate(now), 0.0);
            assert_eq!(router.cert_reply_tx_rate(now), 0.0);
        }
    }
}

#[cfg(test)]
mod untaggable_drop_metric {
    //! The drop this counts is invisible from anywhere else: the route
    //! resolved, the frame was planned, and then it simply never went out. See
    //! `docs/design/implemented/09-mesh-auth-gaps.md` §7.

    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// Nothing dropped, nothing reported — the zero case an operator reads as
    /// "healthy", so it must not drift.
    #[test]
    fn rate_is_zero_before_any_drop() {
        let router = CentralRouter::new(mac(1));
        assert_eq!(router.untaggable_drop_rate(Duration::ZERO), 0.0);
        assert_eq!(router.untaggable_drop_rate(Duration::from_secs(60)), 0.0);
    }

    /// A sustained stream of drops reads as a non-zero rate.
    #[test]
    fn sustained_drops_read_as_a_nonzero_rate() {
        let mut router = CentralRouter::new(mac(1));
        for tick in 0..50 {
            router.record_untaggable_drop(Duration::from_millis(tick * 100));
        }
        assert!(
            router.untaggable_drop_rate(Duration::from_millis(4900)) > 0.0,
            "drops happening now must be visible now"
        );
    }

    /// And it decays once they stop: a bounded here-and-now signal, not a
    /// monotonic total that stays alarming forever after one bad minute.
    #[test]
    fn the_rate_decays_once_drops_stop() {
        let mut router = CentralRouter::new(mac(1));
        for tick in 0..50 {
            router.record_untaggable_drop(Duration::from_millis(tick * 100));
        }
        let during = router.untaggable_drop_rate(Duration::from_millis(4900));
        let long_after = router.untaggable_drop_rate(Duration::from_secs(600));
        assert!(
            long_after < during,
            "rate must decay after the drops stop: {during} -> {long_after}"
        );
    }
}

#[cfg(test)]
mod cert_responder {
    //! The responder half of lazy cert distribution: a locally-delivered
    //! `CertReq` (this node is the terminal originator whose cert was
    //! asked for) is answered immediately when a route to the requester
    //! exists, or parked and flushed opportunistically once one appears.

    use super::*;
    use batman::wire::BatmanCertReplyPacket;
    use batman::wire::BatmanCertReqPacket;
    use batman::wire::BatmanOgmPacket;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    /// The address the identity seeded with `n` derives.
    ///
    /// Since the key↔address binding (design 09 §5) a certificate's subject is
    /// the address its key derives, so this module pairs `mac(n)` with the
    /// keypair seeded `n` rather than numbering addresses independently.
    pub(super) fn mac(n: u8) -> Mac {
        wayfinder_auth::Keypair::from_seed(&[n; 32]).derived_mac()
    }

    pub(super) fn link_frame_bytes(src: u8, dst: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(mac(dst).as_bytes());
        v.extend_from_slice(mac(src).as_bytes());
        v.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// A signed OGM from `orig` (via `orig_auth`), to prime the responder's
    /// route table and cert cache — a 1-hop OGM, so the neighbor discovered
    /// is `orig` itself.
    pub(super) fn signed_ogm(
        orig_auth: &mut auth::OgmAuth,
        orig: Mac,
        seqno: u32,
        ttl: u8,
    ) -> Vec<u8> {
        let ogm_hdr_len = core::mem::size_of::<BatmanOgmPacket>();
        let mut buf = vec![0u8; 512];
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            flags: 0,
            seqno: seqno.to_be(),
            orig,
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        buf[..ogm_hdr_len].copy_from_slice(ogm.as_bytes());
        let len = orig_auth.augment_ogm(0, &mut buf, ogm_hdr_len).unwrap();
        buf.truncate(len);
        buf
    }

    /// A `CertReq` from a requester we already have a route to is answered
    /// immediately with this node's own cert, addressed back toward the
    /// requester's next hop.
    #[test]
    fn cert_req_answered_immediately_when_route_exists() {
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        let responder_kp = wayfinder_auth::Keypair::from_seed(&[1; 32]);
        let responder_cert = authority.issue_cert(
            mac(1),
            responder_kp.ed_pubkey(),
            responder_kp.x_pubkey(),
            0,
            1000,
        );
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        router.set_auth(auth::OgmAuth::new(
            responder_kp,
            responder_cert,
            authority.trust_anchor(),
        ));
        router.auth_mut().unwrap().set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );

        let requester_kp = wayfinder_auth::Keypair::from_seed(&[3; 32]);
        let requester_cert = authority.issue_cert(
            mac(3),
            requester_kp.ed_pubkey(),
            requester_kp.x_pubkey(),
            0,
            1000,
        );
        let mut requester_auth =
            auth::OgmAuth::new(requester_kp, requester_cert, authority.trust_anchor());
        requester_auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );

        // Prime a direct route + cert cache from the requester (mac(3)).
        let ogm_bytes = signed_ogm(&mut requester_auth, mac(3), 1, 50);
        let ogm_frame_bytes = link_frame_bytes(3, 0xff, &ogm_bytes);
        let ogm_frame = LinkFrame::ref_from_bytes(&ogm_frame_bytes).unwrap();
        let mut tx = [0u8; 512];
        router.handle_frame(core::time::Duration::ZERO, 0, ogm_frame, &mut tx, &mut ());
        assert_eq!(router.originator_table().count(), 1);

        // The requester asks for our (mac(1)'s) cert.
        let mut req_buf = [0u8; 512];
        let req_len = requester_auth
            .build_cert_request(mac(1), [0; 8], mac(3), &mut req_buf)
            .unwrap();
        let mut payload = Vec::new();
        let hdr = BatmanCertReqPacket {
            packet_type: batman::wire::BatmanPacketType::CertReq.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(&req_buf[..req_len]);
        let req_frame_bytes = link_frame_bytes(3, 1, &payload);
        let req_frame = LinkFrame::ref_from_bytes(&req_frame_bytes).unwrap();

        let mut tx = [0u8; 512];
        let outcome =
            router.handle_frame(core::time::Duration::ZERO, 0, req_frame, &mut tx, &mut ());

        let fwd = outcome
            .forward
            .expect("must answer immediately: a route exists");
        assert_eq!(fwd.dst, mac(3));
        let (reply_hdr, cert_bytes) = BatmanCertReplyPacket::ref_from_prefix(fwd.payload).unwrap();
        assert_eq!(reply_hdr.packet_type, BatmanPacketType::CertReply.as_u8());
        assert_eq!(reply_hdr.dest, mac(3));
        assert_eq!(
            &cert_bytes[..core::mem::size_of::<wayfinder_auth::MembershipCert>()],
            router.auth().unwrap().own_cert().as_bytes()
        );
        assert!(outcome.deliver_local.is_none());
    }

    /// A `CertReq` from a requester we have no route to yet is parked, not
    /// answered — and later flushed once an OGM from that requester (that
    /// itself needs no re-flood) confirms a route back.
    #[test]
    fn cert_req_parked_then_flushed_by_later_ogm() {
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        let responder_kp = wayfinder_auth::Keypair::from_seed(&[1; 32]);
        let responder_cert = authority.issue_cert(
            mac(1),
            responder_kp.ed_pubkey(),
            responder_kp.x_pubkey(),
            0,
            1000,
        );
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        router.set_auth(auth::OgmAuth::new(
            responder_kp,
            responder_cert,
            authority.trust_anchor(),
        ));
        router.auth_mut().unwrap().set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );

        let requester_kp = wayfinder_auth::Keypair::from_seed(&[3; 32]);
        let requester_cert = authority.issue_cert(
            mac(3),
            requester_kp.ed_pubkey(),
            requester_kp.x_pubkey(),
            0,
            1000,
        );
        let mut requester_auth =
            auth::OgmAuth::new(requester_kp, requester_cert, authority.trust_anchor());
        requester_auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );

        // No prior OGM from the requester: no route yet.
        let mut req_buf = [0u8; 512];
        let req_len = requester_auth
            .build_cert_request(mac(1), [0; 8], mac(3), &mut req_buf)
            .unwrap();
        let mut payload = Vec::new();
        let hdr = BatmanCertReqPacket {
            packet_type: batman::wire::BatmanPacketType::CertReq.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(&req_buf[..req_len]);
        let req_frame_bytes = link_frame_bytes(3, 1, &payload);
        let req_frame = LinkFrame::ref_from_bytes(&req_frame_bytes).unwrap();

        let mut tx = [0u8; 512];
        let outcome =
            router.handle_frame(core::time::Duration::ZERO, 0, req_frame, &mut tx, &mut ());
        assert!(outcome.forward.is_none(), "no route yet: must not answer");
        assert!(
            router.auth().unwrap().has_pending_reply(mac(3)),
            "the request must be parked"
        );

        // An OGM from the requester arrives with ttl=1 so it needs no
        // re-flood, leaving the forward slot free for the opportunistic
        // flush.
        let ogm_bytes = signed_ogm(&mut requester_auth, mac(3), 1, 1);
        let ogm_frame_bytes = link_frame_bytes(3, 0xff, &ogm_bytes);
        let ogm_frame = LinkFrame::ref_from_bytes(&ogm_frame_bytes).unwrap();
        let mut tx = [0u8; 512];
        let outcome =
            router.handle_frame(core::time::Duration::ZERO, 0, ogm_frame, &mut tx, &mut ());

        let fwd = outcome
            .forward
            .expect("the parked reply must be flushed once a route appears");
        assert_eq!(fwd.dst, mac(3));
        let (reply_hdr, _) = BatmanCertReplyPacket::ref_from_prefix(fwd.payload).unwrap();
        assert_eq!(reply_hdr.packet_type, BatmanPacketType::CertReply.as_u8());
        assert!(!router.auth().unwrap().has_pending_reply(mac(3)));
    }

    /// A signed *lazy* OGM (`CertFp`, not `Cert`) from `orig_auth`, mirroring
    /// [`signed_ogm`] but for triggering an unresolved-fingerprint fetch.
    fn lazy_signed_ogm(orig_auth: &mut auth::OgmAuth, orig: Mac, seqno: u32, ttl: u8) -> Vec<u8> {
        let ogm_hdr_len = core::mem::size_of::<BatmanOgmPacket>();
        let mut buf = vec![0u8; 512];
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            flags: 0,
            seqno: seqno.to_be(),
            orig,
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        buf[..ogm_hdr_len].copy_from_slice(ogm.as_bytes());
        // Past the full-certificate announcement (design 39 §4.2), which a
        // receiver would verify without a fetch.
        orig_auth.spend_cert_announcement();
        let len = orig_auth
            .augment_ogm_lazy(0, &mut buf, ogm_hdr_len)
            .unwrap();
        buf.truncate(len);
        buf
    }

    /// Receiving a `CertFp` OGM from a never-seen originator triggers a
    /// `CertReq` fetch, which must register on the cert-request send-rate
    /// metric — an operator-visible signal for how often this node is
    /// fetching certs.
    #[test]
    fn fetching_an_unresolved_fingerprint_grows_the_cert_req_tx_rate() {
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        let receiver_kp = wayfinder_auth::Keypair::from_seed(&[1; 32]);
        let receiver_cert = authority.issue_cert(
            mac(1),
            receiver_kp.ed_pubkey(),
            receiver_kp.x_pubkey(),
            0,
            1000,
        );
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        router.set_auth(auth::OgmAuth::new(
            receiver_kp,
            receiver_cert,
            authority.trust_anchor(),
        ));
        router.auth_mut().unwrap().set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        assert_eq!(
            router.cert_req_tx_rate(core::time::Duration::from_secs(1)),
            0.0
        );

        let sender_kp = wayfinder_auth::Keypair::from_seed(&[2; 32]);
        let sender_cert =
            authority.issue_cert(mac(2), sender_kp.ed_pubkey(), sender_kp.x_pubkey(), 0, 1000);
        let mut sender_auth = auth::OgmAuth::new(sender_kp, sender_cert, authority.trust_anchor());
        sender_auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );

        let ogm_bytes = lazy_signed_ogm(&mut sender_auth, mac(2), 1, 50);
        let ogm_frame_bytes = link_frame_bytes(2, 0xff, &ogm_bytes);
        let ogm_frame = LinkFrame::ref_from_bytes(&ogm_frame_bytes).unwrap();
        let mut tx = [0u8; 512];
        let outcome =
            router.handle_frame(core::time::Duration::ZERO, 0, ogm_frame, &mut tx, &mut ());
        assert!(
            outcome.forward.is_some(),
            "an unresolved fingerprint must trigger a CertReq fetch"
        );

        assert!(
            router.cert_req_tx_rate(core::time::Duration::from_secs(1)) > 0.0,
            "fetching an unresolved cert must register on the cert-request send-rate metric"
        );

        // A re-enrollment must not zero the gauge. These two estimators live on
        // `OgmAuth` so each `observe` sits beside the frame it counts, and
        // `set_auth` replaces that struct wholesale — so without
        // `adopt_control_rates` a host node completing a renewal over its
        // socket (once per certificate lifetime) would zero its own
        // cert-cache-churn signal and re-converge from nothing, reading as an
        // idle mesh for a full decay window. `set_auth` is right to discard
        // everything scoped to the credential; a count of frames this node put
        // on the wire is not that.
        let fresh_kp = wayfinder_auth::Keypair::from_seed(&[1; 32]);
        let fresh_cert =
            authority.issue_cert(mac(1), fresh_kp.ed_pubkey(), fresh_kp.x_pubkey(), 0, 2000);
        router.set_auth(auth::OgmAuth::new(
            fresh_kp,
            fresh_cert,
            authority.trust_anchor(),
        ));
        assert!(
            router.cert_req_tx_rate(core::time::Duration::from_secs(1)) > 0.0,
            "a new certificate does not undo the frames this node already sent"
        );
    }

    /// Answering a `CertReq` — immediately, since a route to the requester
    /// already exists — must register on the cert-reply send-rate metric.
    #[test]
    fn answering_a_cert_req_grows_the_cert_reply_tx_rate() {
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        let responder_kp = wayfinder_auth::Keypair::from_seed(&[1; 32]);
        let responder_cert = authority.issue_cert(
            mac(1),
            responder_kp.ed_pubkey(),
            responder_kp.x_pubkey(),
            0,
            1000,
        );
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        router.set_auth(auth::OgmAuth::new(
            responder_kp,
            responder_cert,
            authority.trust_anchor(),
        ));
        router.auth_mut().unwrap().set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        assert_eq!(
            router.cert_reply_tx_rate(core::time::Duration::from_secs(1)),
            0.0
        );

        let requester_kp = wayfinder_auth::Keypair::from_seed(&[3; 32]);
        let requester_cert = authority.issue_cert(
            mac(3),
            requester_kp.ed_pubkey(),
            requester_kp.x_pubkey(),
            0,
            1000,
        );
        let mut requester_auth =
            auth::OgmAuth::new(requester_kp, requester_cert, authority.trust_anchor());
        requester_auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );

        // Prime a direct route back to the requester (mac(3)).
        let ogm_bytes = signed_ogm(&mut requester_auth, mac(3), 1, 50);
        let ogm_frame_bytes = link_frame_bytes(3, 0xff, &ogm_bytes);
        let ogm_frame = LinkFrame::ref_from_bytes(&ogm_frame_bytes).unwrap();
        let mut tx = [0u8; 512];
        router.handle_frame(core::time::Duration::ZERO, 0, ogm_frame, &mut tx, &mut ());

        let mut req_buf = [0u8; 512];
        let req_len = requester_auth
            .build_cert_request(mac(1), [0; 8], mac(3), &mut req_buf)
            .unwrap();
        let mut payload = Vec::new();
        let hdr = BatmanCertReqPacket {
            packet_type: batman::wire::BatmanPacketType::CertReq.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(&req_buf[..req_len]);
        let req_frame_bytes = link_frame_bytes(3, 1, &payload);
        let req_frame = LinkFrame::ref_from_bytes(&req_frame_bytes).unwrap();
        let mut tx = [0u8; 512];
        let outcome =
            router.handle_frame(core::time::Duration::ZERO, 0, req_frame, &mut tx, &mut ());
        assert!(outcome.forward.is_some(), "must answer immediately");

        assert!(
            router.cert_reply_tx_rate(core::time::Duration::from_secs(1)) > 0.0,
            "answering a CertReq must register on the cert-reply send-rate metric"
        );
    }
}

#[cfg(test)]
mod mcast_forwarding {
    //! Selective multicast forwarding: a multicast frame is sent as an
    //! individual [`BatmanPacketType::Mcast`] packet to each interested originator when
    //! the listener count is within [`MCAST_FANOUT`], else flooded.

    use super::*;
    use batman::wire::BatmanOgmPacket;
    use batman::wire::BatmanPacketType;
    use batman::wire::BatmanTvlvHdr;
    use batman::wire::TvlvType;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    const INNER: &[u8] = &[0x45, 0x00, 0x00, 0x10, 0x99];

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// A multicast group MAC (`01:00:5e:00:00:NN`).
    fn group(n: u8) -> Mac {
        Mac([0x01, 0x00, 0x5e, 0x00, 0x00, n])
    }

    /// Serialise a `LinkFrame`, Ethernet-shaped: `[dst][src][proto BE][payload]`.
    fn link_frame_bytes(src: Mac, dst: Mac, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(dst.as_bytes());
        v.extend_from_slice(src.as_bytes());
        v.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// Feed `router` an OGM originated by `orig` but relayed by `via`, so the
    /// router learns `via` as the next hop toward `orig`.
    fn learn_route_via(router: &mut CentralRouter, orig: Mac, via: Mac, seqno: u32) {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: seqno.to_be(),
            orig,
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        let bytes = link_frame_bytes(via, Mac::BROADCAST, ogm.as_bytes());
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        router.batman.note_exempt(via, 0);
        router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());
    }

    /// Feed `router` an OGM from `orig` announcing interest in `groups`, so the
    /// router learns `orig` as a listener for them.
    fn learn_listener(router: &mut CentralRouter, orig: Mac, seqno: u32, groups: &[Mac]) {
        let mut value = Vec::new();
        for g in groups {
            value.extend_from_slice(g.as_bytes());
        }
        let tvlv_hdr = BatmanTvlvHdr {
            tvlv_type: TvlvType::Mcast.as_u8(),
            version: 1,
            len: (value.len() as u16).to_be(),
        };
        let tvlv_total = core::mem::size_of::<BatmanTvlvHdr>() + value.len();
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: seqno.to_be(),
            orig,
            reserved: 0,
            tq: 255,
            tvlv_len: (tvlv_total as u16).to_be(),
        };
        let mut payload = ogm.as_bytes().to_vec();
        payload.extend_from_slice(tvlv_hdr.as_bytes());
        payload.extend_from_slice(&value);

        let bytes = link_frame_bytes(orig, Mac::BROADCAST, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());
    }

    /// With no known listeners for a group, the plan is to flood.
    #[test]
    fn no_listeners_plans_flood() {
        let router = CentralRouter::new(mac(1));
        assert_eq!(router.mcast_plan(group(5)), McastPlan::Flood);
    }

    /// A handful of known listeners (within fanout) plans selective unicast,
    /// and `mcast_targets` lists exactly those originators.
    #[test]
    fn known_listeners_plan_unicast_and_list_targets() {
        let mut router = CentralRouter::new(mac(1));
        learn_listener(&mut router, mac(2), 1, &[group(5)]);
        learn_listener(&mut router, mac(3), 1, &[group(5)]);

        assert_eq!(router.mcast_plan(group(5)), McastPlan::Unicast);
        let mut targets: Vec<Mac> = router.mcast_targets(group(5)).collect();
        targets.sort_by_key(|m| m.0);
        assert_eq!(targets, vec![mac(2), mac(3)]);
    }

    /// More listeners than the fanout threshold falls back to flooding.
    #[test]
    fn over_fanout_plans_flood() {
        let mut router = CentralRouter::new(mac(1));
        for n in 0..=(MCAST_FANOUT as u8) {
            learn_listener(&mut router, mac(10 + n), 1, &[group(5)]);
        }
        assert_eq!(router.mcast_plan(group(5)), McastPlan::Flood);
    }

    /// A frame sink that records what the router emitted.
    #[derive(Default)]
    pub(super) struct Collect(pub Vec<(Mac, Vec<u8>)>);

    impl interfaces::engine::FrameSink for Collect {
        fn push(&mut self, f: interfaces::frame::LinkFrameData<'_>) -> bool {
            self.0.push((f.dst, f.payload.to_vec()));
            true
        }
    }

    /// `handle_local_mcast` wraps the frame in an `Mcast` packet naming the
    /// listener, preserving the inner payload.
    #[test]
    fn handle_local_mcast_wraps_in_mcast_packet() {
        use batman::wire::McastPacketView;

        let mut router = CentralRouter::new(mac(1));
        let mut tx = [0u8; 256];
        let mut out = Collect::default();
        router
            .handle_local_mcast(Duration::ZERO, &[mac(7)], INNER, &mut tx, &mut out)
            .expect("mcast packet should build");

        assert_eq!(out.0.len(), 1);
        let (dst, payload) = &out.0[0];
        assert_eq!(*dst, mac(7));
        let view = McastPacketView::parse(payload).unwrap();
        assert_eq!(view.header.packet_type, BatmanPacketType::Mcast.as_u8());
        assert_eq!(view.dests, &[mac(7)]);
        assert!(view.header.ttl > 1);
        assert_eq!(view.inner, INNER);
    }

    /// **The batching the design exists for, at the sender.** Listeners
    /// sharing a next hop travel in one frame naming all of them, not one
    /// frame each.
    #[test]
    fn local_mcast_batches_listeners_that_share_a_next_hop() {
        use batman::wire::McastPacketView;

        let mut router = CentralRouter::new(mac(1));
        // Nothing is known about 4, 5 or 6, so each resolves to itself as a
        // presumed direct neighbour — three distinct next hops, three frames.
        let mut tx = [0u8; 256];
        let mut split = Collect::default();
        router
            .handle_local_mcast(
                Duration::ZERO,
                &[mac(4), mac(5), mac(6)],
                INNER,
                &mut tx,
                &mut split,
            )
            .unwrap();
        assert_eq!(split.0.len(), 3, "distinct next hops do not merge");

        // Learn that all three sit behind node 2, and the same call now costs
        // one frame carrying all three destinations.
        for (i, d) in [4u8, 5, 6].iter().enumerate() {
            learn_route_via(&mut router, mac(*d), mac(2), i as u32 + 1);
        }
        let mut batched = Collect::default();
        router
            .handle_local_mcast(
                Duration::ZERO,
                &[mac(4), mac(5), mac(6)],
                INNER,
                &mut tx,
                &mut batched,
            )
            .unwrap();

        assert_eq!(batched.0.len(), 1, "one next hop is one frame");
        assert_eq!(batched.0[0].0, mac(2));
        let view = McastPacketView::parse(&batched.0[0].1).unwrap();
        assert_eq!(view.dests, &[mac(4), mac(5), mac(6)]);
    }

    /// **The sender excludes itself** — a member that is also the originator
    /// already has the frame, which is why nothing is ever sent back toward
    /// the originator.
    #[test]
    fn local_mcast_never_addresses_the_sender() {
        use batman::wire::McastPacketView;

        let mut router = CentralRouter::new(mac(1));
        let mut tx = [0u8; 256];
        let mut out = Collect::default();
        router
            .handle_local_mcast(Duration::ZERO, &[mac(1), mac(7)], INNER, &mut tx, &mut out)
            .unwrap();

        assert_eq!(out.0.len(), 1);
        let view = McastPacketView::parse(&out.0[0].1).unwrap();
        assert_eq!(view.dests, &[mac(7)], "our own ident never appears");
    }

    /// A list that resolves to nothing routable is an error, not an empty
    /// success — the caller asked for delivery that did not happen.
    #[test]
    fn local_mcast_with_no_routable_listener_is_an_error() {
        let mut router = CentralRouter::new(mac(1));
        let mut tx = [0u8; 256];
        let mut out = Collect::default();
        assert!(matches!(
            router.handle_local_mcast(Duration::ZERO, &[mac(1)], INNER, &mut tx, &mut out),
            Err(LocalSendError::RouteUnproven)
        ));
        assert!(out.0.is_empty());
    }

    /// A host frame that does not fit the transmit buffer once wrapped is
    /// dropped gracefully (no panic) and counted; a frame that fits is not.
    #[test]
    fn oversize_local_frame_is_counted_not_panicked() {
        let mut router = CentralRouter::new(mac(1));

        // A tiny buffer that cannot hold even the unicast header + payload.
        let mut tiny = [0u8; 4];
        assert!(
            router
                .handle_local(Duration::ZERO, mac(2), INNER, &mut tiny)
                .is_err()
        );
        assert_eq!(router.oversize_drops(), 1);

        // A second oversize drop bumps the counter without a second warn.
        assert!(
            router
                .handle_local(Duration::ZERO, mac(2), INNER, &mut tiny)
                .is_err()
        );
        assert_eq!(router.oversize_drops(), 2);

        // A frame that fits does not touch the counter.
        let mut ok = [0u8; 256];
        assert!(
            router
                .handle_local(Duration::ZERO, mac(2), INNER, &mut ok)
                .is_ok()
        );
        assert_eq!(router.oversize_drops(), 2);
    }

    /// A full 1500-byte host frame fits, fully wrapped, in a
    /// [`MAX_LINK_FRAME_LEN`](interfaces::frame::MAX_LINK_FRAME_LEN) buffer — the
    /// size the data path actually uses — so it is never an oversize drop.
    #[test]
    fn full_mtu_host_frame_fits_max_link_frame_buffer() {
        use interfaces::frame::MAX_LINK_FRAME_LEN;

        let mut router = CentralRouter::new(mac(1));
        let host_frame = [0u8; 1514]; // 1500 MTU + 14-byte Ethernet header
        let mut tx = [0u8; MAX_LINK_FRAME_LEN];
        assert!(
            router
                .handle_local(Duration::ZERO, mac(2), &host_frame, &mut tx)
                .is_ok()
        );
        assert_eq!(router.oversize_drops(), 0);
    }
}

#[cfg(test)]
mod throughput {
    use super::*;
    use core::time::Duration;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// A fresh router reports no interfaces and no throughput.
    #[test]
    fn no_interfaces_until_touched() {
        let router = CentralRouter::new(mac(1));
        assert_eq!(router.num_interfaces(), 0);
        assert_eq!(router.interface_throughput(0, Duration::ZERO), None);
    }

    /// Configuring an interface's OGM schedule registers it for throughput
    /// reporting at a zero rate, before any traffic.
    #[test]
    fn configuring_interface_registers_zero_rate() {
        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_ogm(
            2,
            Duration::from_secs(1),
            Duration::from_secs(8),
            Duration::ZERO,
        );
        // iface_count widens to cover the highest configured index.
        assert_eq!(router.num_interfaces(), 3);
        let tp = router
            .interface_throughput(2, Duration::from_secs(1))
            .unwrap();
        assert_eq!(tp, InterfaceThroughput::default());
    }

    /// `apply_runtime_trickle_config` installs the new Trickle bounds (like
    /// `configure_interface_ogm`) and additionally marks the router's runtime
    /// config as active, distinguishing a live override from startup wiring.
    /// Matches real deployment flow: startup wiring registers the interface via
    /// `configure_interface_ogm` first, and only afterward could a runtime
    /// override arrive.
    #[test]
    fn apply_runtime_trickle_config_marks_active_and_installs_bounds() {
        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_ogm(
            0,
            Duration::from_secs(1),
            Duration::from_secs(8),
            Duration::ZERO,
        );
        assert!(!router.runtime_config_active());

        let applied = router.apply_runtime_trickle_config(
            0,
            Duration::from_millis(500),
            Duration::from_millis(4000),
            Duration::ZERO,
        );

        assert!(applied);
        assert!(router.runtime_config_active());
        let entry = router.ogm_schedule().find(|e| e.iface_idx == 0).unwrap();
        assert_eq!(entry.min_interval, Duration::from_millis(500));
        assert_eq!(entry.max_interval, Duration::from_millis(4000));
    }

    /// An index that doesn't correspond to any interface registered at startup
    /// is rejected rather than silently marking the router as having an active
    /// runtime override that didn't actually apply anything.
    #[test]
    fn apply_runtime_trickle_config_rejects_unregistered_interface() {
        let mut router = CentralRouter::new(mac(1));

        let applied = router.apply_runtime_trickle_config(
            0,
            Duration::from_millis(500),
            Duration::from_millis(4000),
            Duration::ZERO,
        );

        assert!(!applied);
        assert!(!router.runtime_config_active());
    }

    /// A steady stream of equal-sized frames at a fixed cadence converges on the
    /// true byte/frame rate.
    #[test]
    fn steady_stream_converges_on_true_rate() {
        let mut e = RateEstimator::default();
        // 100 bytes every 0.1s == 1000 B/s and 10 frames/s.
        let mut t = Duration::ZERO;
        for _ in 0..400 {
            e.observe(t, 100);
            t += Duration::from_millis(100);
        }
        let (bps, fps) = e.rate(t);
        assert!((bps - 1000.0).abs() < 50.0, "bps={bps}");
        assert!((fps - 10.0).abs() < 0.5, "fps={fps}");
    }

    /// Several frames sharing one instant accumulate into the same bucket and
    /// are folded together once time advances, rather than dividing by a zero
    /// interval.  Three 50-byte frames at one instant must read identically to a
    /// single 150-byte frame at that instant — the burst is not lost, and there
    /// is no division by a zero interval.
    #[test]
    fn simultaneous_frames_accumulate() {
        let mut split = RateEstimator::default();
        split.observe(Duration::ZERO, 50);
        split.observe(Duration::ZERO, 50);
        split.observe(Duration::ZERO, 50);

        let mut combined = RateEstimator::default();
        combined.observe(Duration::ZERO, 150);

        let (split_bps, _) = split.rate(Duration::from_secs(1));
        let (combined_bps, _) = combined.rate(Duration::from_secs(1));
        assert!(split_bps.is_finite());
        assert!(
            (split_bps - combined_bps).abs() < 1e-9,
            "{split_bps} vs {combined_bps}"
        );
        // But the per-frame counts differ: the split bucket saw three frames.
        assert_eq!(split.pending_frames, 3);
        assert_eq!(combined.pending_frames, 1);
    }

    /// An interface that goes quiet decays toward zero as the read instant
    /// advances, rather than reporting a stale rate forever.
    #[test]
    fn idle_interface_decays_toward_zero() {
        let mut e = RateEstimator::default();
        let mut t = Duration::ZERO;
        for _ in 0..100 {
            e.observe(t, 1000);
            t += Duration::from_millis(100);
        }
        let (busy, _) = e.rate(t);
        assert!(busy > 1000.0, "should be carrying traffic: {busy}");
        // Now read far in the future with no further frames: rate collapses.
        let (idle, _) = e.rate(t + Duration::from_secs(60));
        assert!(
            idle < busy / 10.0,
            "idle rate {idle} should be far below {busy}"
        );
    }

    /// One fold has a closed form: blending a bucket of `b` bytes held over `dt`
    /// seconds into a prior rate `r` gives `(r·τ + b) / (τ + dt)`. Pins the
    /// estimator's arithmetic, not just its convergence, so a change of number
    /// representation cannot quietly change what it reports.
    #[test]
    fn one_fold_matches_closed_form() {
        let mut e = RateEstimator::default();
        e.observe(Duration::ZERO, 1000);
        // Folds the 1000-byte bucket over 1 s: (0·5 + 1000) / (5 + 1).
        e.observe(Duration::from_secs(1), 600);
        // Read 2 s later: folds the 600-byte bucket over 2 s.
        let (bps, fps) = e.rate(Duration::from_secs(3));
        let r1 = 1000.0 / 6.0;
        let want_bps = (r1 * 5.0 + 600.0) / 7.0;
        let want_fps = ((1.0 / 6.0) * 5.0 + 1.0) / 7.0;
        assert!((bps - want_bps).abs() < 0.01, "bps={bps} want {want_bps}");
        assert!((fps - want_fps).abs() < 0.01, "fps={fps} want {want_fps}");
    }

    /// Frames tens of microseconds apart (the tick driver's virtual clock, a
    /// fast host link) still measure: the interval is not rounded to zero.
    #[test]
    fn sub_millisecond_cadence_converges() {
        let mut e = RateEstimator::default();
        // 10 bytes every 100 µs == 100 kB/s and 10 000 frames/s.
        let mut t = Duration::ZERO;
        // 160 s, ~32 τ: the EWMA's own approach from zero is below 10⁻⁹ fps,
        // so what remains is the fold's stall.
        for _ in 0..1_600_000 {
            e.observe(t, 10);
            t += Duration::from_micros(100);
        }
        let (bps, fps) = e.rate(t);
        assert!((bps - 100_000.0).abs() < 1_000.0, "bps={bps}");
        // A one-frame bucket's fold stalls up to (τ+dt)/(2·dt) LSBs short of
        // the true rate; the frame rate's format keeps that far below 1 fps.
        assert!((fps - 10_000.0).abs() < 1.0, "fps={fps}");
    }

    /// A frame every 30 s (a LoRa OGM cadence, and the scale of the cert and
    /// untaggable-drop counters) reads as one frame per 30 s, not a value
    /// quantized or stalled several percent away from it.
    #[test]
    fn slow_frame_rate_is_resolved() {
        let mut e = RateEstimator::default();
        let mut t = Duration::ZERO;
        for _ in 0..60 {
            e.observe(t, 50);
            t += Duration::from_secs(30);
        }
        let (_, fps) = e.rate(t - Duration::from_secs(30));
        let want = 1.0 / 30.0;
        assert!((fps - want).abs() < want * 1e-3, "fps={fps} want {want}");
    }

    /// A frame rate falling from 10 kfps to 10 fps settles on 10 fps rather
    /// than stalling above it.
    #[test]
    fn falling_frame_rate_settles() {
        let mut e = RateEstimator::default();
        let mut t = Duration::ZERO;
        for _ in 0..100_000 {
            e.observe(t, 10);
            t += Duration::from_micros(100);
        }
        // 120 s, ~24 τ: the EWMA's own decay of the old rate is below 10⁻⁶ fps,
        // so what remains is the fold's stall.
        for _ in 0..1_200 {
            e.observe(t, 10);
            t += Duration::from_millis(100);
        }
        let (_, fps) = e.rate(t - Duration::from_millis(100));
        assert!((fps - 10.0).abs() < 0.01, "fps={fps}");
    }

    /// A gigabyte-per-second host link converges rather than saturating.
    #[test]
    fn high_rate_does_not_saturate() {
        let mut e = RateEstimator::default();
        // 64 KiB every 64 µs ≈ 1.02 GB/s.
        let mut t = Duration::ZERO;
        // 1.6 M frames == 102 s, about 20 τ: converged well inside 1%.
        for _ in 0..1_600_000 {
            e.observe(t, 65_536);
            t += Duration::from_micros(64);
        }
        let (bps, _) = e.rate(t);
        assert!((bps - 1.024e9).abs() < 1.024e7, "bps={bps}");
    }

    /// Extreme inputs (a huge bucket, a day-long gap) neither panic nor read
    /// as anything but a finite, non-negative rate.
    #[test]
    fn extreme_inputs_stay_finite() {
        let mut e = RateEstimator::default();
        for _ in 0..1000 {
            e.observe(Duration::ZERO, usize::MAX);
        }
        e.observe(Duration::from_micros(1), 1);
        let (bps, fps) = e.rate(Duration::from_micros(1));
        assert!(bps.is_finite() && bps >= 0.0, "bps={bps}");
        assert!(fps.is_finite() && fps >= 0.0, "fps={fps}");

        // A day-long silence: the spike decays (by τ/(τ+dt), not to zero).
        let day = Duration::from_secs(86_400);
        e.observe(day, 1);
        let (later_bps, later_fps) = e.rate(day * 2);
        assert!(later_bps.is_finite() && (0.0..bps).contains(&later_bps));
        assert!(later_fps.is_finite() && (0.0..fps).contains(&later_fps));
    }

    /// Receiving a frame through the normal path advances the interface's
    /// receive rate; the transmit rate stays zero until something is sent.
    #[test]
    fn handle_frame_drives_rx_rate_only() {
        let mut router = CentralRouter::new(mac(1));
        let frame_bytes = {
            // A minimal non-BATMAN frame is fine: rx is counted before demux.
            let mut raw = Vec::new();
            raw.extend_from_slice(mac(1).as_bytes()); // dst = self
            raw.extend_from_slice(mac(2).as_bytes()); // src
            raw.extend_from_slice(&0x88B5u16.to_be_bytes()); // experimental proto, dropped
            raw.extend_from_slice(&[0u8; 100]);
            raw
        };
        let mut tx = [0u8; 1500];
        let mut t = Duration::ZERO;
        for _ in 0..50 {
            let frame = LinkFrame::ref_from_bytes(&frame_bytes).unwrap();
            router.handle_frame(t, 0, frame, &mut tx, &mut ());
            t += Duration::from_millis(100);
        }
        let tp = router.interface_throughput(0, t).unwrap();
        assert!(tp.rx_bps > 0.0, "rx_bps={}", tp.rx_bps);
        assert!(tp.rx_fps > 0.0, "rx_fps={}", tp.rx_fps);
        assert_eq!(tp.tx_bps, 0.0);
        assert_eq!(tp.tx_fps, 0.0);
    }

    /// `record_tx` drives the transmit rate independently per interface.
    #[test]
    fn record_tx_drives_tx_rate_per_interface() {
        let mut router = CentralRouter::new(mac(1));
        let mut t = Duration::ZERO;
        for _ in 0..50 {
            router.record_tx(1, 200, t);
            t += Duration::from_millis(100);
        }
        let tp = router.interface_throughput(1, t).unwrap();
        assert!(tp.tx_bps > 0.0, "tx_bps={}", tp.tx_bps);
        assert_eq!(tp.rx_bps, 0.0);
        // Interface 0 was never touched by traffic but index 1 widened the count.
        let tp0 = router.interface_throughput(0, t).unwrap();
        assert_eq!(tp0, InterfaceThroughput::default());
    }

    /// Out-of-range indices are ignored, not panics.
    #[test]
    fn out_of_range_interface_is_noop() {
        let mut router = CentralRouter::new(mac(1));
        router.record_tx(MAX_INTERFACES + 4, 100, Duration::ZERO);
        assert_eq!(router.num_interfaces(), 0);
    }
}

#[cfg(test)]
mod node_metrics {
    use super::*;
    use batman::wire::BatmanOgmPacket;
    use core::time::Duration;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn link_frame_bytes(src: Mac, dst: Mac, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(dst.as_bytes());
        out.extend_from_slice(src.as_bytes());
        out.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Feed one OGM so the router learns `orig` as a direct neighbour with the
    /// given transmission quality.  A full TTL makes it a one-hop path.
    fn feed_direct_ogm(router: &mut CentralRouter, orig: Mac, seqno: u32, tq: u8) {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: seqno.to_be(),
            orig,
            reserved: 0,
            tq,
            tvlv_len: 0,
        };
        let bytes = link_frame_bytes(orig, Mac::BROADCAST, ogm.as_bytes());
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        router.batman.note_exempt(orig, 0);
        router.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
    }

    /// A fresh router reports empty, non-zero-capacity tables and no neighbours.
    #[test]
    fn fresh_router_reports_empty_tables() {
        let router = CentralRouter::new(mac(1));
        assert_eq!(router.originator_occupancy(), (0, ORIGINATOR_CAPACITY));
        assert_eq!(router.broadcast_dedup_occupancy(), (0, ORIGINATOR_CAPACITY));
        assert_eq!(router.local_mcast_occupancy().0, 0);
        assert_eq!(router.mcast_member_occupancy().0, 0);
        assert_eq!(router.neighbor_count(), 0);
    }

    /// Joining local multicast groups fills the local-mcast table.
    #[test]
    fn local_mcast_groups_fill_table() {
        let mut router = CentralRouter::new(mac(1));
        let groups = [Mac::from_ipv4_multicast("224.0.0.1".parse().unwrap())];
        router.set_local_mcast_groups(Duration::ZERO, &groups);
        assert_eq!(router.local_mcast_occupancy().0, 1);
    }

    /// A direct OGM registers the originator as a one-hop neighbour and fills the
    /// originator table.
    #[test]
    fn direct_ogm_counts_as_neighbor() {
        let mut router = CentralRouter::new(mac(1));
        feed_direct_ogm(&mut router, mac(2), 1, 255);
        assert_eq!(router.originator_count(), 1);
        assert_eq!(router.originator_occupancy().0, 1);
        assert_eq!(router.neighbor_count(), 1);
    }
}

#[cfg(test)]
mod keepalive_route_selection {
    use batman::wire::BatmanKeepAlivePacket;
    use batman::wire::BatmanOgmPacket;
    use core::time::Duration;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn link_frame_bytes(src: Mac, dst: Mac, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(dst.as_bytes());
        out.extend_from_slice(src.as_bytes());
        out.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Feed one OGM for `orig`, relayed by immediate neighbor `via` on
    /// interface `iface_idx`, at instant `now`.
    fn feed_ogm_via(
        router: &mut CentralRouter,
        orig: Mac,
        via: Mac,
        iface_idx: usize,
        seqno: u32,
        tq: u8,
        now: Duration,
    ) {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: seqno.to_be(),
            orig,
            reserved: 0,
            tq,
            tvlv_len: 0,
        };
        let bytes = link_frame_bytes(via, Mac::BROADCAST, ogm.as_bytes());
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        router.batman.note_exempt(via, iface_idx);
        router.handle_frame(now, iface_idx, frame, &mut tx, &mut ());
    }

    /// Feed one keep-alive heartbeat from immediate neighbor `via` on
    /// interface `iface_idx`, at instant `now`.
    fn feed_keepalive_via(router: &mut CentralRouter, via: Mac, iface_idx: usize, now: Duration) {
        let pkt = BatmanKeepAlivePacket {
            packet_type: BatmanPacketType::Keepalive.as_u8(),
            version: BATMAN_VERSION,
        };
        let bytes = link_frame_bytes(via, Mac::BROADCAST, pkt.as_bytes());
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        router.handle_frame(now, iface_idx, frame, &mut tx, &mut ());
    }

    /// Set up two alternate paths to `dest`: a high-TQ path via neighbor 2 on
    /// interface 0 (keep-alive armed with a 1s learned cadence), and a
    /// lower-TQ path via neighbor 3 on interface 1 (no keep-alives at all —
    /// opt-in by observation). Returns the router positioned at t=1s, right
    /// after the second keep-alive teaches the 1s cadence.
    fn build_two_paths(router: &mut CentralRouter, dest: Mac) {
        feed_ogm_via(router, dest, mac(2), 0, 1, 255, Duration::ZERO);
        feed_ogm_via(router, dest, mac(3), 1, 1, 100, Duration::ZERO);
        // Neighbor 2's own OGM, so it's a known originator in its own right —
        // a keep-alive is only accepted from a neighbor we've actually heard
        // an OGM from.
        feed_ogm_via(router, mac(2), mac(2), 0, 1, 255, Duration::ZERO);
        feed_keepalive_via(router, mac(2), 0, Duration::ZERO);
        feed_keepalive_via(router, mac(2), 0, Duration::from_secs(1));
    }

    /// `handle_local` — the primary locally-originated-traffic path — routes
    /// via the healthy alternate once the incumbent's keep-alive is missed,
    /// even though its raw OGM TQ was higher. This is the fix for the
    /// critical finding: `handle_local` used to call the cached, non-time-
    /// aware `lookup_route`, which never saw keep-alive (or even OGM)
    /// staleness until this node's own next OGM tick.
    #[test]
    fn handle_local_switches_to_live_alternate_after_keepalive_miss() {
        let mut router = CentralRouter::new(mac(1));
        let dest = mac(9);
        build_two_paths(&mut router, dest);

        let mut tx = [0u8; 256];
        let before = router
            .handle_local(Duration::from_secs(1), dest, b"hi", &mut tx)
            .unwrap();
        assert_eq!(before.dst, mac(2), "before any miss, higher TQ wins");

        let mut tx2 = [0u8; 256];
        let after = router
            .handle_local(Duration::from_secs(5), dest, b"hi", &mut tx2)
            .unwrap();
        assert_eq!(
            after.dst,
            mac(3),
            "after a missed keep-alive, the live alternate must win"
        );
    }

    /// `get_egress_interface` follows the same switch: the interface with the
    /// best link quality for the *chosen* next hop changes once the
    /// incumbent's keep-alive is missed.
    #[test]
    fn get_egress_interface_switches_after_keepalive_miss() {
        let mut router = CentralRouter::new(mac(1));
        let dest = mac(9);
        build_two_paths(&mut router, dest);

        assert_eq!(
            router.get_egress_interface(Duration::from_secs(1), dest),
            Some(EgressInterface::Interface(0)),
            "before any miss, neighbor 2's interface wins"
        );
        assert_eq!(
            router.get_egress_interface(Duration::from_secs(5), dest),
            Some(EgressInterface::Interface(1)),
            "after a missed keep-alive, neighbor 3's interface must win"
        );
    }

    /// `resolve_route` (the read-only management-API path) follows the same
    /// switch as `handle_local`/`get_egress_interface`.
    #[test]
    fn resolve_route_switches_after_keepalive_miss() {
        let mut router = CentralRouter::new(mac(1));
        let dest = mac(9);
        build_two_paths(&mut router, dest);

        let (next_hop, _) = router.resolve_route(Duration::from_secs(1), dest);
        assert_eq!(next_hop, mac(2));

        let (next_hop, _) = router.resolve_route(Duration::from_secs(5), dest);
        assert_eq!(next_hop, mac(3));
    }

    /// A router that has never heard a keep-alive reports an empty table.
    #[test]
    fn keepalive_table_empty_when_nothing_heard() {
        let router = CentralRouter::new(mac(1));
        assert_eq!(router.keepalive_table(Duration::ZERO).count(), 0);
    }

    /// `keepalive_table` reports the learned cadence and elapsed time
    /// correctly, and its `missed` flag matches the same miss/no-miss
    /// transition the route-selection tests above observe indirectly.
    #[test]
    fn keepalive_table_reports_entry_and_missed_flag() {
        let mut router = CentralRouter::new(mac(1));
        let dest = mac(9);
        build_two_paths(&mut router, dest);

        let entries: Vec<_> = router.keepalive_table(Duration::from_secs(1)).collect();
        assert_eq!(
            entries.len(),
            1,
            "only neighbor 2 has ever sent a keep-alive"
        );
        let e = entries[0];
        assert_eq!(e.neighbor, mac(2));
        assert_eq!(e.ms_since_last_heard, 0, "just heard at t=1s");
        assert_eq!(
            e.interval_estimate_ms, 1000,
            "learned from the 1s gap between the two heartbeats"
        );
        assert!(!e.missed, "within budget just after the second heartbeat");

        let entries: Vec<_> = router.keepalive_table(Duration::from_secs(5)).collect();
        let e = entries[0];
        assert_eq!(e.ms_since_last_heard, 4000);
        assert!(e.missed, "past the 3 * 1s budget since last heard at t=1s");
    }
}

#[cfg(test)]
mod tq_clamp_integration {
    //! The local-TQ clamp wired through [`CentralRouter`]: a measured poor link
    //! caps an OGM's advertised TQ, but metric-less transports (which report
    //! [`LinkMetrics::default`]) must apply no clamp — otherwise their
    //! normalized quality of 0 would wrongly zero every route.
    use super::*;
    use batman::wire::BatmanOgmPacket;
    use core::time::Duration;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use interfaces::link::LinkMetrics;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// One direct OGM from `orig` advertising transmission quality `tq`.
    fn ogm_frame_bytes(orig: Mac, tq: u8) -> Vec<u8> {
        let ogm = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 1u32.to_be(),
            orig,
            reserved: 0,
            tq,
            tvlv_len: 0,
        };
        let mut out = Vec::new();
        out.extend_from_slice(Mac::BROADCAST.as_bytes());
        out.extend_from_slice(orig.as_bytes());
        out.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        out.extend_from_slice(ogm.as_bytes());
        out
    }

    /// Metric-less transports report [`LinkMetrics::default`]; the router must
    /// not clamp, so the only reduction is the normal one-hop attenuation
    /// (255 - 10 = 245).  Guards the regression where a normalized-to-0 quality
    /// zeroed every TQ.
    #[test]
    fn metricless_frame_does_not_clamp() {
        let mut router = CentralRouter::new(mac(1));
        let bytes = ogm_frame_bytes(mac(2), 255);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        router.batman.note_exempt(mac(2), 0);
        router.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        assert_eq!(router.batman.originator_table[&mac(2)].max_tq, 245);
    }

    /// A real, poor measured link caps the advertised TQ at that link quality.
    #[test]
    fn measured_poor_link_clamps_tq() {
        let mut router = CentralRouter::new(mac(1));
        let bytes = ogm_frame_bytes(mac(2), 255);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 256];
        let metrics = LinkMetrics {
            rssi_dbm: None,
            snr_db: None,
            quality: Some(40),
        };
        router.batman.note_exempt(mac(2), 0);
        router.handle_frame_with_metrics(Duration::ZERO, 0, frame, metrics, &mut tx, &mut ());
        assert_eq!(router.batman.originator_table[&mac(2)].max_tq, 40);
    }
}

#[cfg(test)]
mod keepalive_config_validation {
    use core::time::Duration;
    use interfaces::frame::Mac;

    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// A degenerate (zero) configured interval is floored to
    /// [`MIN_KEEPALIVE_INTERVAL`] rather than left near-zero, which would
    /// otherwise arm a `TrickleTimer` that fires on effectively every tick —
    /// a config typo turning into a self-inflicted heartbeat flood.
    #[test]
    fn configure_interface_keepalive_clamps_a_degenerate_interval() {
        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_keepalive(0, Some(Duration::ZERO), Duration::ZERO);
        let armed = router.batman.keepalive_timers[0]
            .as_ref()
            .expect("interface armed");
        assert!(
            armed.i_min() >= MIN_KEEPALIVE_INTERVAL,
            "a zero interval must be floored to a sane minimum, not left at ~0"
        );
    }

    /// A sane, already-reasonable interval passes through unclamped.
    #[test]
    fn configure_interface_keepalive_leaves_a_sane_interval_unclamped() {
        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_keepalive(0, Some(Duration::from_secs(5)), Duration::ZERO);
        let armed = router.batman.keepalive_timers[0]
            .as_ref()
            .expect("interface armed");
        assert_eq!(armed.i_min(), Duration::from_secs(5));
    }
}

#[cfg(test)]
mod ogm_auth_integration {
    //! End-to-end opt-in OGM auth through `CentralRouter`: a signed OGM is
    //! accepted by a same-mesh peer, an unsigned or foreign-mesh OGM is dropped
    //! when auth is on, and the unauthenticated mode is unchanged.
    use super::*;
    use core::time::Duration;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Keypair;
    use zerocopy::FromBytes;

    /// The address the identity seeded with `n` derives.
    ///
    /// Since the key↔address binding (design 09 §5) a certificate's subject is
    /// the address its key derives, so this module pairs `mac(n)` with the
    /// keypair seeded `n` rather than numbering addresses independently.
    fn mac(n: u8) -> Mac {
        wayfinder_auth::Keypair::from_seed(&[n; 32]).derived_mac()
    }

    /// A router for the node whose identity is seeded with `n`, with auth
    /// enabled against `authority`'s mesh.
    ///
    /// Takes one number, not an address and a seed: the address *is* `mac(n)`
    /// (design 09 §5 — a certificate's subject is the address its key derives),
    /// so passing them separately only created the chance to pair the wrong
    /// ones, which is what the fixtures here used to do.
    fn router_with_auth(authority: &Authority, n: u8) -> CentralRouter {
        let m = mac(n);
        let kp = Keypair::from_seed(&[n; 32]);
        let cert = authority.issue_cert(m, kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut r = CentralRouter::new(m);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        auth::testutil::with_session(&mut auth, n);
        r.set_auth(auth);
        r
    }

    /// Mark `macs` as having proven themselves next hops for `r`.
    ///
    /// Enabling auth turns on the next-hop proof gate, so an unproven relay
    /// carries no data — correct, but orthogonal to what most of these tests
    /// are about. The real challenge/response exchange has its own coverage
    /// (`auth::proof::tests`, `batman::engine::tests`, and this module's own
    /// `an_uncredentialed_candidate_does_not_starve_a_legitimate_ones_proof`,
    /// which drives `poll_challenge` end to end); this shortcut keeps a test
    /// of *route selection* about route selection.
    fn prove(r: &mut CentralRouter, macs: &[Mac], now: Duration) {
        for m in macs {
            r.batman.note_proven(now, *m, 0);
        }
    }

    /// Drive one OGM out of `r` and return its serialized payload.
    fn poll_ogm_bytes(r: &mut CentralRouter) -> Vec<u8> {
        let mut tx = [0u8; 1500];
        let out = r.poll(Duration::ZERO, 0, &mut tx).expect("ogm produced");
        out.payload.to_vec()
    }

    /// Wrap an OGM payload in a broadcast LinkFrame from `src`.
    fn link_frame(src: Mac, ogm: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(Mac::BROADCAST.as_bytes());
        v.extend_from_slice(src.as_bytes());
        v.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        v.extend_from_slice(ogm);
        v
    }

    /// Feed `ogm` (from `src`) into `b` and report how many originators it learned.
    fn feed(b: &mut CentralRouter, src: Mac, ogm: &[u8]) -> usize {
        let bytes = link_frame(src, ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1500];
        b.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        b.originator_count()
    }

    /// Feed `ogm` (from `src`) into `b` on interface `iface`, reporting how
    /// many originators it learned.  The link index is the only thing that
    /// varies from [`feed`].
    fn feed_on(b: &mut CentralRouter, src: Mac, ogm: &[u8], iface: usize) -> usize {
        let bytes = link_frame(src, ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1500];
        b.handle_frame(Duration::ZERO, iface, frame, &mut tx, &mut ());
        b.originator_count()
    }

    /// Before a neighbour has proven itself, a frame to it (a certificate
    /// request, say) leaves by the link-quality table, which anyone can write
    /// by forging a source address. A forged frame on a fast link that measures
    /// no signal must not pull that traffic off the link the neighbour is
    /// really on, so speed counts only on an open mesh (design 52 §4).
    #[test]
    fn a_forged_frame_on_a_fast_link_does_not_steer_an_unproven_neighbour() {
        use crate::link::LinkSpeed;

        let hear = |r: &mut CentralRouter| {
            r.set_link_speed(0, LinkSpeed::Slow);
            r.set_link_speed(1, LinkSpeed::Fast);
            let bytes = link_frame(mac(2), &[0xff]);
            let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
            let mut tx = [0u8; 1500];
            // Weak on purpose: below the quality at which speed stops counting.
            let lora = LinkMetrics {
                quality: Some(10),
                ..Default::default()
            };
            r.handle_frame_with_metrics(Duration::ZERO, 0, frame, lora, &mut tx, &mut ());
            r.handle_frame(Duration::ZERO, 1, frame, &mut tx, &mut ());
            r.get_egress_interface(Duration::ZERO, mac(2))
        };
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        assert_eq!(
            hear(&mut router_with_auth(&authority, 1)),
            Some(EgressInterface::Interface(0))
        );
        assert_eq!(
            hear(&mut CentralRouter::new(mac(1))),
            Some(EgressInterface::Interface(1)),
            "an open mesh has no proof to wait for, and takes the fast link"
        );
    }

    /// **Authentication is a property of the frame, never of the link it
    /// arrived on.**
    ///
    /// This is the invariant §6 of
    /// `docs/design/implemented/08-internet-links-headscale-vpn.md` argues for
    /// and that nothing else enforces. A VPN-backed mesh link is an ordinary
    /// `LinkTransport::Udp` whose addresses happen to sit in the tunnel's
    /// range, so it is tempting to reason that WireGuard's transport integrity
    /// makes the mesh's own signing redundant there and to skip it per link.
    /// It is not redundant, for two reasons that outlive any particular link:
    ///
    /// * BATMAN-adv is multi-hop. A signed OGM is forwarded and re-verified by
    ///   nodes many hops past the originator, over links (LoRa, BLE, 802.15.4)
    ///   the tunnel never covered. A tunnel secures exactly the one hop it
    ///   terminates, not the path a frame travels afterward.
    /// * Tunnel reachability is not current `MembershipCert` validity. A
    ///   stolen preauth key, or a node whose certificate was revoked while its
    ///   VPN registration lagged, would get fully trusted mesh access on that
    ///   link — and revocation would stop being enforced there at all.
    ///
    /// So the assertion is deliberately about *sameness across links* rather
    /// than about any one link: whatever verdict a frame earns on interface 0
    /// it must earn on every other interface, because the router has no notion
    /// of a trusted link and must not grow one.
    #[test]
    fn authentication_never_varies_by_link() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);

        let mut signer = router_with_auth(&authority, 1);
        let signed = poll_ogm_bytes(&mut signer);
        let mut plain = CentralRouter::new(mac(1));
        let unsigned = poll_ogm_bytes(&mut plain);

        // Every interface the router has, not just a sample: a per-link escape
        // hatch would most plausibly be added for one specific index.
        for iface in 0..MAX_INTERFACES {
            let mut node = router_with_auth(&authority, 2);
            assert_eq!(
                feed_on(&mut node, mac(1), &signed, iface),
                1,
                "a signed OGM must be accepted on interface {iface}"
            );

            let mut node = router_with_auth(&authority, 2);
            assert_eq!(
                feed_on(&mut node, mac(1), &unsigned, iface),
                0,
                "an unsigned OGM must be dropped on interface {iface}; no link is \
                 trusted enough to skip verification, however it is carried"
            );
        }
    }

    /// A signed OGM is accepted by a peer on the same mesh.
    #[test]
    fn signed_ogm_accepted_by_same_mesh() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        let ogm = poll_ogm_bytes(&mut a);
        let mut b = router_with_auth(&authority, 2);
        assert_eq!(feed(&mut b, mac(1), &ogm), 1);
    }

    /// An unsigned OGM (from a node not running auth) is dropped under auth.
    #[test]
    fn unsigned_ogm_dropped_when_auth_enabled() {
        let mut plain = CentralRouter::new(mac(1));
        let ogm = poll_ogm_bytes(&mut plain);
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = router_with_auth(&authority, 2);
        assert_eq!(
            feed(&mut b, mac(1), &ogm),
            0,
            "unsigned OGM must be dropped under auth"
        );
    }

    /// Enabling auth at runtime resets learned routing state: a route learned
    /// while the node was open (under no auth) is dropped, so the node
    /// re-converges cleanly under the new identity/anchor.
    #[test]
    fn set_auth_resets_learned_routing_state() {
        // While open, the node learns a neighbour from an unsigned OGM.
        let mut peer = CentralRouter::new(mac(1));
        let ogm = poll_ogm_bytes(&mut peer);
        let mut node = CentralRouter::new(mac(2)); // auth off
        assert_eq!(
            feed(&mut node, mac(1), &ogm),
            1,
            "learns the neighbour while open"
        );

        // Enabling auth drops the pre-auth route.
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[3; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        node.set_auth(auth);
        assert_eq!(
            node.originator_count(),
            0,
            "set_auth must reset learned routing state"
        );
    }

    /// `set_auth`'s reset must also drop next-hop proof state, not just the
    /// originator table.
    ///
    /// A proof answered under the *old* pairwise key material says nothing
    /// about the new identity/trust anchor `set_auth` just installed — the
    /// same reasoning `set_auth`'s own doc gives for dropping routes and
    /// link-quality. Leaving `proven`/`challenged` behind would let a MAC
    /// proven under a stale regime keep carrying data for up to
    /// `MAX_MISSED_PROOFS` proof cycles after re-anchoring, exactly the
    /// window the reset exists to close.
    #[test]
    fn set_auth_also_resets_next_hop_proof_state() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = CentralRouter::new(mac(2));

        // Anchor once, so the proof gate is live and `proof_current` reports
        // the recorded proof rather than the unauthenticated-mesh `true`.
        let first = Keypair::from_seed(&[4; 32]);
        let first_cert = authority.issue_cert(mac(2), first.ed_pubkey(), first.x_pubkey(), 0, 1000);
        let mut first_auth = crate::auth::OgmAuth::new(first, first_cert, authority.trust_anchor());
        first_auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        node.set_auth(first_auth);

        node.batman.note_proven(Duration::ZERO, mac(5), 0);
        assert!(
            node.proof_current(Duration::ZERO, mac(5)),
            "the proof is current under the regime it was answered in"
        );

        // Re-anchor onto fresh identity/trust-anchor material.
        let kp = Keypair::from_seed(&[3; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        node.set_auth(auth);

        assert!(
            !node.proof_current(Duration::ZERO, mac(5)),
            "a proof answered under the old regime must not survive set_auth"
        );
    }

    /// A next-hop proof must not outlive the pairwise key it was answered
    /// with (`docs/design/implemented/09-mesh-auth-gaps.md` §8.10).
    ///
    /// Certificate expiry drops a lapsed member's keys from `OgmAuth`, which is
    /// §6's fix and correct on its own. The engine's `proven` table is separate
    /// state and was not swept when that happened, so the two halves disagreed
    /// for up to `MAX_MISSED_PROOFS` intervals: selection kept choosing the
    /// lapsed neighbour because its proof still read current, while the data
    /// plane had no key to tag a frame to it and dropped every one at dispatch.
    /// **The route reported healthy and the traffic over it vanished** — and
    /// renewal could not rescue it from inside the window either, because
    /// `issue_challenge` fails closed for a neighbour with no key.
    ///
    /// The two are one event, as they already are for revocation and for
    /// re-anchoring: expiry was the *measured* path that dropped the key and
    /// left the proof standing. A full-cache eviction does the same with no
    /// clock involved, which is why the sweep is written against a predicate
    /// rather than an eviction event — see
    /// [`a_key_evicted_by_cache_pressure_takes_its_proof_too`].
    #[test]
    fn an_expired_neighbours_key_takes_its_next_hop_proof_with_it() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut victim = router_with_auth(&authority, 1);

        // Bob's certificate lapses at t=200, inside victim's clock's reach.
        let bob_kp = Keypair::from_seed(&[2; 32]);
        let bob_cert = authority.issue_cert(mac(2), bob_kp.ed_pubkey(), bob_kp.x_pubkey(), 0, 200);
        let mut bob = CentralRouter::new(mac(2));
        let mut bob_auth = crate::auth::OgmAuth::new(bob_kp, bob_cert, authority.trust_anchor());
        bob_auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        bob.set_auth(bob_auth);

        // Prove bob first, so his OGM installs him as the selected next hop
        // rather than sitting as an unproven path.
        prove(&mut victim, &[mac(2)], Duration::ZERO);
        let ogm = poll_ogm_bytes(&mut bob);
        feed(&mut victim, mac(2), &ogm);

        assert_eq!(
            victim
                .batman
                .originator_table
                .get(&mac(2))
                .and_then(|r| r.best_next_hop),
            Some(mac(2)),
            "setup: victim selected bob as its next hop"
        );
        assert!(
            victim.proof_current(Duration::ZERO, mac(2)),
            "setup: and reads his proof as current"
        );
        assert!(
            victim
                .auth()
                .expect("auth")
                .neighbor_x_pubkey(mac(2))
                .is_some(),
            "setup: while still holding the key that proof was answered with"
        );

        // Walk the certificate-validity clock past bob's expiry, the way a
        // driver does on every pass of its loop.
        victim.set_auth_time(Duration::ZERO, wayfinder_auth::Clocked::At(300));

        assert!(
            victim
                .auth()
                .expect("auth")
                .neighbor_x_pubkey(mac(2))
                .is_none(),
            "the lapsed member's key is evicted"
        );
        assert!(
            !victim.proof_current(Duration::ZERO, mac(2)),
            "and the proof it was answered with must go with it, or selection \
             keeps choosing a hop the data plane cannot tag for"
        );
        assert_eq!(
            victim
                .batman
                .originator_table
                .get(&mac(2))
                .and_then(|r| r.best_next_hop),
            None,
            "so the route table stops reporting a usable path it does not have"
        );
    }

    /// The same blackhole, reached without a clock at all: a live member pushed
    /// out of a **full** neighbour-key cache.
    ///
    /// This is the case that decided the shape of the fix. §8.10's first draft
    /// proposed handing the engine the MACs `evict_expired_neighbors` dropped,
    /// which would have closed the measured path and left this one open —
    /// `cache_neighbor` reuses a slot when the table is full, that slot may
    /// hold a live member, and no expiry is
    /// involved, so an expiry handler never sees it. Sweeping on the predicate
    /// "can the data plane still tag for this peer" covers both without having
    /// to enumerate the ways a key can go.
    ///
    /// Note the clock never moves here.
    #[test]
    fn a_key_evicted_by_cache_pressure_takes_its_proof_too() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut victim = router_with_auth(&authority, 1);

        // Bob is proven and selected, and is the *first* entry in the key cache
        // — the slot `cache_neighbor` takes when full. `prove` tells the engine
        // alone, so his key is not held, which a clock running ahead or an OGM
        // schedule slowed at run time can also produce.
        prove(&mut victim, &[mac(2)], Duration::ZERO);
        let mut bob = router_with_auth(&authority, 2);
        let bob_ogm = poll_ogm_bytes(&mut bob);
        feed(&mut victim, mac(2), &bob_ogm);
        assert_eq!(
            victim
                .batman
                .originator_table
                .get(&mac(2))
                .and_then(|r| r.best_next_hop),
            Some(mac(2)),
            "setup: bob is the selected next hop"
        );

        // Fill the cache to capacity, then one past it. Every certificate here
        // is valid for the same window bob's is; nothing expires.
        for n in 3..=(crate::auth::MAX_NEIGHBOR_KEYS as u8 + 2) {
            let mut other = router_with_auth(&authority, n);
            let ogm = poll_ogm_bytes(&mut other);
            feed(&mut victim, mac(n), &ogm);
        }
        assert!(
            victim
                .auth()
                .expect("auth")
                .neighbor_x_pubkey(mac(2))
                .is_none(),
            "setup: bob was pushed out of the full cache"
        );

        // The same clock value as the router was built with: this reconciliation
        // is not driven by time passing.
        victim.set_auth_time(Duration::ZERO, wayfinder_auth::Clocked::At(100));

        assert!(
            !victim.proof_current(Duration::ZERO, mac(2)),
            "a proof is worth no more than this node's ability to use the key it \
             was answered with, however that key went"
        );
        assert_eq!(
            victim
                .batman
                .originator_table
                .get(&mac(2))
                .and_then(|r| r.best_next_hop),
            None,
            "so the route stops reporting a path the data plane cannot tag for"
        );
    }

    /// wf-0mj5 through the router: OGMs of originators heard through a
    /// neighbour, more than the key cache holds, leave the neighbours' keys in
    /// place, because the OGM gate tells auth who put each OGM on the air.
    #[test]
    fn originators_heard_through_a_relay_do_not_push_out_a_neighbours_key() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = router_with_auth(&authority, 1);
        let neighbours = [2u8, 3, 4];
        for n in neighbours {
            let ogm = poll_ogm_bytes(&mut router_with_auth(&authority, n));
            feed(&mut node, mac(n), &ogm);
            // Re-broadcast by another neighbour, as it is in a real mesh.
            feed(&mut node, mac(if n == 2 { 3 } else { 2 }), &ogm);
        }
        for n in 5..=(crate::auth::MAX_NEIGHBOR_KEYS as u8 + 8) {
            let ogm = poll_ogm_bytes(&mut router_with_auth(&authority, n));
            feed(&mut node, mac(2), &ogm);
        }
        let auth = node.auth().expect("auth");
        for n in neighbours {
            assert!(auth.has_live_key(mac(n)), "neighbour {n} lost its key");
        }
    }

    /// A neighbour's key is held for as long as the proof answered with it
    /// lasts, whatever this node's OGM schedule, and not much longer: a LoRa
    /// relay proves its neighbours every two minutes, a WiFi node every few
    /// seconds.
    #[test]
    fn a_key_is_held_for_as_long_as_the_proof_answered_with_it() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        for i_max in [20u64, 128] {
            let mut node = router_with_auth(&authority, 1);
            node.configure_interface_ogm(
                0,
                Duration::from_secs(1),
                Duration::from_secs(i_max),
                Duration::ZERO,
            );
            assert_eq!(
                node.batman.proof_lifetime(),
                Duration::from_secs(3 * i_max),
                "setup"
            );
            let wall = wayfinder_auth::Clocked::At(100);
            let at = |s: u64| Duration::from_secs(s);
            node.set_auth_time(Duration::ZERO, wall);
            let ogm = poll_ogm_bytes(&mut router_with_auth(&authority, 2));
            feed(&mut node, mac(2), &ogm);
            node.auth_mut().expect("auth").hold_key(mac(2));

            let mut others = 3..;
            let mut fill = |node: &mut CentralRouter| {
                for n in others.by_ref().take(crate::auth::MAX_NEIGHBOR_KEYS) {
                    let ogm = poll_ogm_bytes(&mut router_with_auth(&authority, n));
                    feed(node, mac(n), &ogm);
                }
                node.auth().expect("auth").has_live_key(mac(2))
            };
            node.set_auth_time(at(3 * i_max), wall);
            assert!(fill(&mut node), "the proof lasts {} s", 3 * i_max);
            node.set_auth_time(at(3 * i_max + 2), wall);
            assert!(!fill(&mut node), "and the key little longer");
        }
    }

    /// A neighbour can route through this node without this node routing
    /// through it, and then nothing else would challenge it. Its frames prompt
    /// the challenge that earns its key a hold, once the cache is full.
    #[test]
    fn a_frame_from_an_unheld_neighbor_prompts_a_challenge_when_the_cache_is_full() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = router_with_auth(&authority, 1);
        let mut peer = router_with_auth(&authority, 2);
        let node_ogm = poll_ogm_bytes(&mut node);
        feed(&mut peer, mac(1), &node_ogm);
        let mut tx = [0u8; 256];
        let mut frame_from_peer = |node: &mut CentralRouter| {
            let mut trailer = [0u8; crate::auth::DIRECTED_TRAILER_LEN];
            let auth = peer.auth_mut().expect("auth");
            auth.tag_directed(mac(1), b"frame", &mut trailer)
                .expect("the peer holds the node's key");
            let auth = node.auth_mut().expect("auth");
            assert!(auth.verify_directed(mac(2), b"frame", &trailer));
        };

        // Certificates only, so the node holds keys and no path to anyone.
        let hear = |node: &mut CentralRouter, n: u8| {
            let ogm = poll_ogm_bytes(&mut router_with_auth(&authority, n));
            let auth = node.auth_mut().expect("auth");
            assert_eq!(auth.verify_ogm(&ogm), crate::auth::OgmVerdict::Verified);
        };
        hear(&mut node, 2);
        frame_from_peer(&mut node);
        assert!(
            node.poll_challenge(Duration::ZERO, &mut tx).is_none(),
            "with room to spare a hold is worth nothing"
        );

        for n in 3..=(crate::auth::MAX_NEIGHBOR_KEYS as u8 + 1) {
            hear(&mut node, n);
        }
        frame_from_peer(&mut node);
        assert_eq!(
            node.next_challenge_after(Duration::ZERO),
            Some(Duration::ZERO)
        );
        let (dst, _) = node
            .poll_challenge(Duration::ZERO, &mut tx)
            .expect("the peer is challenged");
        assert_eq!(dst, mac(2));

        frame_from_peer(&mut node);
        assert!(
            node.poll_challenge(Duration::ZERO, &mut tx).is_none(),
            "but not again at once"
        );
        // Its frames show it is there, so the wait does not double as it does
        // for a neighbour that may be gone.
        for s in 1..=6 {
            frame_from_peer(&mut node);
            assert!(
                node.poll_challenge(Duration::from_secs(s), &mut tx)
                    .is_some(),
                "at {s} s"
            );
        }

        // Its key is displaced between its frame and the poll. Nothing can be
        // sent, so it is not charged an attempt: once the key is back it is
        // challenged at once.
        let at = Duration::from_secs(7);
        frame_from_peer(&mut node);
        hear(&mut node, crate::auth::MAX_NEIGHBOR_KEYS as u8 + 2);
        assert!(!node.auth().expect("auth").has_live_key(mac(2)), "setup");
        assert_eq!(
            node.next_challenge_after(at),
            None,
            "a driver would wake for nothing"
        );
        assert!(node.poll_challenge(at, &mut tx).is_none());
        hear(&mut node, 2);
        frame_from_peer(&mut node);
        assert!(node.poll_challenge(at, &mut tx).is_some());
    }

    /// An OGM signed for another mesh (different trust anchor) is dropped — the
    /// segregation property end to end.
    #[test]
    fn foreign_mesh_ogm_dropped() {
        let theirs = Authority::from_seed(&[9; 32], 0xABCD);
        let mut foreign = router_with_auth(&theirs, 1);
        let ogm = poll_ogm_bytes(&mut foreign);
        let ours = Authority::from_seed(&[1; 32], 0xABCD);
        let mut b = router_with_auth(&ours, 2);
        assert_eq!(
            feed(&mut b, mac(1), &ogm),
            0,
            "foreign-mesh OGM must be dropped"
        );
    }

    /// With auth disabled the router accepts unsigned OGMs exactly as before.
    #[test]
    fn auth_disabled_accepts_unsigned() {
        let mut plain_a = CentralRouter::new(mac(1));
        let ogm = poll_ogm_bytes(&mut plain_a);
        let mut b = CentralRouter::new(mac(2));
        assert_eq!(
            feed(&mut b, mac(1), &ogm),
            1,
            "unauthenticated mode must be unchanged"
        );
    }

    // ── `require_auth`: fail-closed until a valid cert is installed ────────────

    /// `handle_frame_with_metrics` on a `require_auth` node with no cert yet
    /// returns an empty [`RxOutcome`] (no forward, no local delivery) — the
    /// frame is dropped outright rather than merely failing an auth check.
    #[test]
    fn locked_router_returns_empty_rx_outcome() {
        let mut peer = CentralRouter::new(mac(1));
        let ogm = poll_ogm_bytes(&mut peer);
        let bytes = link_frame(mac(1), &ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut node = CentralRouter::new(mac(2));
        node.set_require_auth(true);
        assert!(node.auth_locked());

        let mut tx = [0u8; 1500];
        let outcome = node.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        assert!(outcome.forward.is_none(), "a locked node forwards nothing");
        assert!(
            outcome.deliver_local.is_none(),
            "a locked node delivers nothing locally"
        );
    }

    /// A node that loses its membership hears nothing more, so what it held has
    /// to age out while it is locked. Otherwise the management API would report
    /// those routes and links for good.
    #[test]
    fn a_locked_router_still_forgets_what_it_heard() {
        let mut peer = CentralRouter::new(mac(1));
        let ogm = poll_ogm_bytes(&mut peer);
        let mut node = CentralRouter::new(mac(2));
        assert_eq!(feed(&mut node, mac(1), &ogm), 1);
        assert!(!node.link_quality.records().is_empty());

        node.set_require_auth(true);
        assert!(node.auth_locked());
        let mut tx = [0u8; 1500];
        assert!(
            node.poll(Duration::from_secs(3600), 0, &mut tx).is_none(),
            "a locked node still emits nothing"
        );

        assert!(
            node.batman.originator_table.is_empty(),
            "the route is still held an hour later"
        );
        assert!(
            node.link_quality.records().is_empty(),
            "the link-quality row is still held an hour later"
        );
    }

    /// `poll_keepalive`, like `poll`, fails closed: a `require_auth` node with
    /// no cert yet emits no keep-alive heartbeat either.
    #[test]
    fn poll_keepalive_emits_nothing_while_auth_locked() {
        let mut node = CentralRouter::new(mac(2));
        node.set_require_auth(true);
        assert!(node.auth_locked());

        let mut tx = [0u8; 64];
        assert!(node.poll_keepalive(&mut tx).is_none());
    }

    /// A `require_auth` node with no cert is inert end to end: it neither
    /// learns from nor emits any mesh traffic, and installing a valid cert via
    /// `set_auth` unlocks it so the same traffic is processed normally.
    #[test]
    fn require_auth_locks_the_router_until_a_cert_is_installed() {
        let mut peer = CentralRouter::new(mac(1));
        let ogm = poll_ogm_bytes(&mut peer);

        let mut node = CentralRouter::new(mac(2));
        node.set_require_auth(true);
        assert!(node.auth_locked(), "no cert yet: node must be locked");

        // Locked: an incoming OGM teaches it nothing.
        assert_eq!(
            feed(&mut node, mac(1), &ogm),
            0,
            "locked node must not process any frame"
        );

        // Locked: the router emits nothing on poll (total mesh silence).
        let mut tx = [0u8; 1500];
        assert!(
            node.poll(Duration::ZERO, 0, &mut tx).is_none(),
            "locked node must not emit OGMs"
        );

        // Installing a valid cert unlocks the router.
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[3; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        node.set_auth(auth);
        assert!(!node.auth_locked(), "a valid cert unlocks the router");

        // A signed OGM from a same-mesh peer is now processed normally.
        let mut authed_peer = router_with_auth(&authority, 1);
        let signed_ogm = poll_ogm_bytes(&mut authed_peer);
        assert_eq!(
            feed(&mut node, mac(1), &signed_ogm),
            1,
            "unlocked node processes frames normally"
        );
    }

    /// The default (`require_auth = false`) is unchanged: a node with no cert
    /// still routes exactly as before — a regression guard ensuring the new
    /// fail-closed gate does not affect the open, unauthenticated mode.
    #[test]
    fn require_auth_false_is_unchanged_open_behavior() {
        let mut peer = CentralRouter::new(mac(1));
        let ogm = poll_ogm_bytes(&mut peer);
        let mut node = CentralRouter::new(mac(2)); // require_auth defaults to false
        assert!(!node.auth_locked());
        assert_eq!(
            feed(&mut node, mac(1), &ogm),
            1,
            "open mode is unchanged by the require_auth gate"
        );
    }

    /// A locked node must refuse to originate local unicast/broadcast traffic
    /// (not just refuse to process received frames) — `handle_local` is the
    /// host-egress path, exercised independently of `handle_frame`.
    #[test]
    fn locked_router_rejects_local_egress() {
        let mut node = CentralRouter::new(mac(2));
        node.set_require_auth(true);
        assert!(node.auth_locked());

        let mut tx = [0u8; 256];
        assert!(matches!(
            node.handle_local(Duration::ZERO, mac(9), b"payload", &mut tx),
            Err(LocalSendError::AuthLocked)
        ));

        // Installing a valid cert unlocks local egress too.
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[3; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        node.set_auth(auth);
        assert!(!node.auth_locked());
        assert!(
            node.handle_local(Duration::ZERO, mac(9), b"payload", &mut tx)
                .is_ok()
        );
    }

    /// The same fail-closed gate applies to local multicast egress
    /// (`handle_local_mcast`), which wraps host data in a `BatmanPacketType::Mcast`
    /// packet rather than a unicast/broadcast one.
    #[test]
    fn locked_router_rejects_local_mcast_egress() {
        let mut node = CentralRouter::new(mac(2));
        node.set_require_auth(true);
        assert!(node.auth_locked());

        let mut tx = [0u8; 256];
        assert!(matches!(
            node.handle_local_mcast(
                Duration::ZERO,
                &[mac(9)],
                b"payload",
                &mut tx,
                &mut super::mcast_forwarding::Collect::default()
            ),
            Err(LocalSendError::AuthLocked)
        ));

        // Installing a valid cert unlocks local multicast egress too.
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let kp = Keypair::from_seed(&[3; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        node.set_auth(auth);
        assert!(!node.auth_locked());
        assert!(
            node.handle_local_mcast(
                Duration::ZERO,
                &[mac(9)],
                b"payload",
                &mut tx,
                &mut super::mcast_forwarding::Collect::default()
            )
            .is_ok()
        );
    }

    /// The fail-closed gate must cover the data plane, not just OGMs: a
    /// well-formed `BatmanPacketType::Bcast` frame fed to a locked router must produce a
    /// wholly empty `RxOutcome` — no forward, no local delivery — guarding
    /// against a future refactor that only gates the OGM demux arm.
    #[test]
    fn locked_router_drops_a_forwarded_data_frame() {
        const INNER: &[u8] = &[0x45, 0x00, 0x00, 0x1c, 0xde, 0xad];

        let mut payload = Vec::new();
        let hdr = BatmanBroadcastPacket {
            packet_type: BatmanPacketType::Bcast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            seqno: 7u32.to_be(),
            orig: mac(1),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(INNER);

        let mut bytes = Vec::new();
        bytes.extend_from_slice(Mac::BROADCAST.as_bytes());
        bytes.extend_from_slice(mac(1).as_bytes());
        bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        bytes.extend_from_slice(&payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut node = CentralRouter::new(mac(2));
        node.set_require_auth(true);
        assert!(node.auth_locked());

        let mut tx = [0u8; 256];
        let outcome = node.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        assert!(
            outcome.forward.is_none(),
            "a locked node must not forward a data-plane frame"
        );
        assert!(
            outcome.deliver_local.is_none(),
            "a locked node must not locally deliver a data-plane frame"
        );
    }

    // ── Keep-alive auth: end-to-end signing/verification through `CentralRouter` ──

    /// Feed `payload` into `b` as if received directly from `src` on
    /// `iface_idx` at `now`.
    fn feed_at(b: &mut CentralRouter, src: Mac, iface_idx: usize, payload: &[u8], now: Duration) {
        let bytes = link_frame(src, payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 512];
        b.handle_frame(now, iface_idx, frame, &mut tx, &mut ());
    }

    /// A single spoofed keep-alive can no longer resurrect a genuinely dead
    /// neighbor's route once auth is enabled — the end-to-end regression
    /// test for the vulnerability the auth gate closes. Two alternate paths
    /// to `dest` exist: a high-TQ one via `neighbor_a`, which keep-alives,
    /// and a lower-TQ one via a second relay that never does. Once
    /// `neighbor_a`'s real keep-alives stop and its budget elapses, routing
    /// switches to the alternate (exactly like the unauthenticated case in
    /// `keepalive_route_selection`, proving legitimate keep-alives are still
    /// recorded correctly under auth) — and a forged "resurrection"
    /// keep-alive afterward, claiming to be `neighbor_a`, must not switch it
    /// back.
    #[test]
    fn forged_keepalive_cannot_resurrect_a_dead_route() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut dest = router_with_auth(&authority, 9);
        let mut neighbor_a = router_with_auth(&authority, 2);
        let mut router = router_with_auth(&authority, 1);

        // `dest` originates one signed OGM; the same signed bytes are
        // relayed to `router` via two different neighbors with different
        // advertised TQ. `tq` is a mutable, unsigned-covered field (see
        // `signed_message`'s doc), safe to vary post-signing — mirroring how
        // a real relay's engine attenuates it per hop.
        let ogm_high = poll_ogm_bytes(&mut dest);
        let mut ogm_low = ogm_high.clone();
        ogm_low[15] = 100; // `tq` byte offset within `BatmanOgmPacket`
        feed_at(&mut router, mac(2), 0, &ogm_high, Duration::ZERO);
        feed_at(&mut router, mac(3), 1, &ogm_low, Duration::ZERO);

        // `neighbor_a`'s own OGM, so `router` caches its cert — a
        // precondition for keep-alive verification.
        let ogm_a = poll_ogm_bytes(&mut neighbor_a);
        feed_at(&mut router, mac(2), 0, &ogm_a, Duration::ZERO);

        // Two real, signed keep-alives from `neighbor_a` teach a ~1s cadence.
        let mut tx = [0u8; 128];
        let ka0 = neighbor_a.poll_keepalive(&mut tx).unwrap().payload.to_vec();
        feed_at(&mut router, mac(2), 0, &ka0, Duration::ZERO);
        let mut tx = [0u8; 128];
        let ka1 = neighbor_a.poll_keepalive(&mut tx).unwrap().payload.to_vec();
        feed_at(&mut router, mac(2), 0, &ka1, Duration::from_secs(1));

        // Both relays prove themselves; the gate is orthogonal to the
        // keep-alive selection this test is about.
        prove(&mut router, &[mac(2), mac(3)], Duration::ZERO);

        let mut tx = [0u8; 256];
        let before = router
            .handle_local(Duration::from_secs(1), mac(9), b"hi", &mut tx)
            .unwrap();
        assert_eq!(before.dst, mac(2), "before any miss, higher TQ wins");

        // Re-prove at the later instant: a proof lapses on its own budget, and
        // a running node refreshes it from `poll_due_challenges`.
        prove(&mut router, &[mac(2), mac(3)], Duration::from_secs(5));

        let mut tx2 = [0u8; 256];
        let after = router
            .handle_local(Duration::from_secs(5), mac(9), b"hi", &mut tx2)
            .unwrap();
        assert_eq!(
            after.dst,
            mac(3),
            "after a missed keep-alive, the live alternate must win"
        );

        // An attacker forges a "resurrection" keep-alive claiming to be
        // `neighbor_a`, tampering a captured signature rather than holding
        // its key. It must not verify, so it must not revive the dead route.
        let mut forged = ka1.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0xff;
        feed_at(&mut router, mac(2), 0, &forged, Duration::from_secs(6));

        let mut tx3 = [0u8; 256];
        let still_after = router
            .handle_local(Duration::from_secs(6), mac(9), b"hi", &mut tx3)
            .unwrap();
        assert_eq!(
            still_after.dst,
            mac(3),
            "a forged keep-alive must not resurrect the dead route"
        );
    }

    // ── `handle_local` must not fall back to an unproven route ─────────────

    /// The interception this whole feature exists to prevent, reproduced at
    /// `handle_local` — the *locally originated* send path, not a relay.
    ///
    /// `next_hop(now, dest) == None` has two different causes since the
    /// next-hop proof gate landed: "no route is known at all" (`dest` may be
    /// a direct, non-mesh peer — the original, legitimate meaning of the
    /// `unwrap_or(dest)` fallback this replaces) and "a route is known, but
    /// its next hop has not proven itself" (exactly the state an attacker's
    /// spoofed or replayed OGM puts a route in — gap 1/2). Falling back to
    /// `dest` in the second case addresses the frame directly to a
    /// destination that is not actually one hop away, over whatever egress
    /// the attacker-poisonable link-quality table picks — silently
    /// reintroducing the interception this feature exists to close, for
    /// every locally-originated frame sent before the real relay proves
    /// itself. See `docs/design/implemented/09-mesh-auth-gaps.md` §4.
    #[test]
    fn handle_local_refuses_a_route_with_no_proven_next_hop() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut dest = router_with_auth(&authority, 9);
        let mut router = router_with_auth(&authority, 1);

        // `dest`'s own signed OGM, relayed by mac(2) — a route is learned,
        // but nothing about the relay is trusted: `router` has never even
        // seen mac(2)'s own OGM, let alone proven it.
        let ogm = poll_ogm_bytes(&mut dest);
        feed_at(&mut router, mac(2), 0, &ogm, Duration::ZERO);
        assert_eq!(router.originator_count(), 1, "the route is learned");

        let mut tx = [0u8; 256];
        let err = router
            .handle_local(Duration::ZERO, mac(9), b"hi", &mut tx)
            .expect_err("a route whose next hop has not proven itself must be refused");
        assert_eq!(err, LocalSendError::RouteUnproven);
    }

    /// The legitimate half of the same fallback survives: a destination with
    /// *no* route at all (a direct, non-mesh peer on the link, or simply
    /// unknown) is still dispatched to directly — refusing every unrouted
    /// destination would break reaching a plain device behind the TAP
    /// bridge, which never runs BATMAN at all.
    #[test]
    fn handle_local_still_falls_back_to_an_unrouted_destination() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = router_with_auth(&authority, 1);

        let mut tx = [0u8; 256];
        let out = router
            .handle_local(Duration::ZERO, mac(42), b"hi", &mut tx)
            .expect("no route known at all must still fall back to dest");
        assert_eq!(out.dst, mac(42));
    }

    // ── `poll_challenge` must not starve on an uncredentialed candidate ────

    /// An outsider that only ever relays a real member's OGM (gap 1/2's own
    /// attack, and precisely the case this feature exists to leave unproven
    /// forever) must not permanently block every *other* candidate's proof.
    ///
    /// No challenge can be made for a candidate with no cached key — the
    /// ordinary state of exactly the attacker this feature defends against.
    /// `poll_due_challenges` loops `poll_challenge` until it returns `None`,
    /// so one that gave up at such a candidate would starve every legitimate
    /// one behind it — turning the held gap-1/2 attack into an active,
    /// uncredentialed denial of service worse than the blackhole it
    /// replaced.
    #[test]
    fn an_uncredentialed_candidate_does_not_starve_a_legitimate_ones_proof() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = router_with_auth(&authority, 1);
        let mut orig = router_with_auth(&authority, 9);
        let mut real_neighbor = router_with_auth(&authority, 2);

        // An outsider (mac 3, no credential at all) relays `orig`'s genuine
        // signed OGM under its own link-layer source. `router` verifies
        // `orig`'s signature (which attests nothing about the relay) and
        // records the outsider as a candidate next hop — discovered first,
        // so it is the one `challenge_candidates` offers on every poll.
        let orig_ogm = poll_ogm_bytes(&mut orig);
        feed_at(&mut router, mac(3), 0, &orig_ogm, Duration::ZERO);

        // A real, credentialed neighbor is discovered right after.
        let neighbor_ogm = poll_ogm_bytes(&mut real_neighbor);
        feed_at(&mut router, mac(2), 0, &neighbor_ogm, Duration::ZERO);

        let mut tx = [0u8; 64];
        let (target, _) = router
            .poll_challenge(Duration::ZERO, &mut tx)
            .expect("the outsider is passed over, not waited for");
        assert_eq!(target, mac(2));
        assert!(router.poll_challenge(Duration::ZERO, &mut tx).is_none());
    }

    /// A neighbour whose key is not held is not charged an attempt, and gives
    /// the driver nothing to wake for. When the key does arrive it is
    /// challenged at once. In a full cache a newcomer's key is soon displaced
    /// again, so waiting out a backoff would miss the moment every time.
    #[test]
    fn a_neighbour_is_challenged_as_soon_as_its_key_arrives() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = router_with_auth(&authority, 1);
        let mut tx = [0u8; 64];

        // Heard only as a relay of someone else's advert, so its key is not
        // known yet.
        let relayed = poll_ogm_bytes(&mut router_with_auth(&authority, 9));
        feed_at(&mut router, mac(3), 0, &relayed, Duration::ZERO);
        assert!(router.poll_challenge(Duration::ZERO, &mut tx).is_none());
        assert_eq!(
            router.next_challenge_after(Duration::ZERO),
            None,
            "a driver would wake for nothing"
        );

        let own = poll_ogm_bytes(&mut router_with_auth(&authority, 3));
        let at = Duration::from_millis(1);
        feed_at(&mut router, mac(3), 0, &own, at);
        assert_eq!(router.next_challenge_after(at), Some(Duration::ZERO));
        let (target, _) = router.poll_challenge(at, &mut tx).expect("its key is held");
        assert_eq!(target, mac(3));
        assert!(
            router
                .next_challenge_after(at)
                .is_some_and(|d| !d.is_zero()),
            "a challenge that did go out still backs off"
        );
    }

    /// Whether `r` currently holds a link-quality row for `neighbor` — the
    /// thing `GetLinkQualityTable` reports, and the dashboard row this is all
    /// about.
    fn has_link_quality_row(r: &CentralRouter, neighbor: Mac) -> bool {
        r.link_quality_records()
            .iter()
            .any(|e| e.neighbor == neighbor)
    }

    /// A revoked node that is still on the wire stops appearing in the
    /// link-quality table.
    ///
    /// Regression test for the "revoked node still shows a signal-quality row"
    /// report. Three things stacked up to produce it. Link-quality accounting
    /// is deliberately *pre-auth* — a frame contributes its signal information
    /// before any upper layer can drop it — so a revoked node kept re-creating
    /// its row on every frame. The only thing that removed rows ran on the
    /// periodic tick (`retain_live`, against the originator table the
    /// revocation had purged), so the row was deleted once per tick and
    /// reinserted milliseconds later. Essentially every read saw it.
    ///
    /// Both halves are asserted here: the row must go *at ingestion* rather
    /// than at the next tick, and a further frame from a node that has not
    /// stopped transmitting must not bring it back.
    #[test]
    fn a_revoked_sender_stops_populating_the_link_quality_table() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = router_with_auth(&authority, 1);
        let revoked = mac(9);

        // Baseline: an ordinary member's OGM builds the row this is about.
        let mut peer = router_with_auth(&authority, 9);
        let ogm = poll_ogm_bytes(&mut peer);
        assert_eq!(feed(&mut node, revoked, &ogm), 1);
        assert!(
            has_link_quality_row(&node, revoked),
            "the row must exist before revocation, or this proves nothing"
        );

        // `not_before = 50` is at or after the peer's certificate was issued
        // (`router_with_auth` issues from 0), so the record cancels it.
        let record = authority.revoke(revoked, 50, 1_000_000);
        assert!(node.ingest_revocation(&record, Duration::ZERO));
        assert!(
            !has_link_quality_row(&node, revoked),
            "the row must go when the revocation lands, not at the next tick — a \
             management read between the two would still show the revoked node"
        );

        // The revoked node does not know it was revoked, so it keeps emitting.
        // This is the frame that used to re-create the row.
        let ogm = poll_ogm_bytes(&mut peer);
        assert_eq!(
            feed(&mut node, revoked, &ogm),
            0,
            "a revoked node must not be learned as an originator again"
        );
        assert!(
            !has_link_quality_row(&node, revoked),
            "a frame from a revoked sender must not re-create its link-quality row"
        );
    }

    /// The same, for a revocation that arrives over the air instead of from an
    /// operator.
    #[test]
    fn a_flooded_revocation_drops_the_link_quality_row_at_once() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = router_with_auth(&authority, 1);
        let mut relay = router_with_auth(&authority, 2);
        let revoked = mac(9);
        let ogm = poll_ogm_bytes(&mut router_with_auth(&authority, 9));
        feed(&mut node, revoked, &ogm);
        assert!(has_link_quality_row(&node, revoked));

        let record = authority.revoke(revoked, 50, 1_000_000);
        assert!(relay.ingest_revocation(&record, Duration::ZERO));
        // The relay hears that `node` lacks it.
        let ogm = poll_ogm_bytes(&mut node);
        feed(&mut relay, mac(1), &ogm);
        let ogm = poll_ogm_bytes(&mut relay);
        feed(&mut node, mac(2), &ogm);

        assert!(
            !node.batman.originator_table.contains_key(&revoked),
            "the revocation did not arrive, so this proves nothing"
        );
        assert!(!has_link_quality_row(&node, revoked));
        assert!(has_link_quality_row(&node, mac(2)));
    }

    /// A node the authority re-admitted is accepted again, row and all.
    ///
    /// The gate above keys on the *link source*, before anything verifies the
    /// frame — so the obvious form of it (drop every frame from a MAC we hold a
    /// record for) would lock a re-admitted node out permanently. Its new
    /// certificate reaches this node only inside an OGM, and caching it is what
    /// clears the shun; dropping the OGM first means the shun can never clear
    /// and the node waits out `not_after`. That is exactly what revoking by
    /// invalidity date rather than by MAC forever exists to avoid, so the
    /// control plane is deliberately not gated here.
    #[test]
    fn a_readmitted_node_is_not_locked_out_by_the_revoked_sender_gate() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = router_with_auth(&authority, 1);
        let readmitted = mac(9);

        let record = authority.revoke(readmitted, 50, 1_000_000);
        assert!(node.ingest_revocation(&record, Duration::ZERO));

        // Re-issued *after* the revocation instant: a deliberate re-admission,
        // which `RevocationRecord::cancels` spares. Under the *same* key, which
        // is the only shape re-admission can take now — a certificate names the
        // address its key derives, so a re-keyed node is a different address and
        // a different originator (design 09 §5).
        let kp = Keypair::from_seed(&[9; 32]);
        let cert = authority.issue_cert(readmitted, kp.ed_pubkey(), kp.x_pubkey(), 60, 1000);
        let mut peer = CentralRouter::new(readmitted);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        peer.set_auth(auth);

        let ogm = poll_ogm_bytes(&mut peer);
        assert_eq!(
            feed(&mut node, readmitted, &ogm),
            1,
            "a certificate issued after the revocation must still be admitted"
        );

        // The re-admitting OGM's *own* signal sample is skipped: the shun is
        // evaluated once, when the frame arrives, and this is the very frame
        // that clears it. One sample, and it heals itself on the next frame —
        // which is worth far less than keeping the accounting pre-auth for
        // every sender that is not shunned.
        assert!(
            !has_link_quality_row(&node, readmitted),
            "the frame that clears the shun is still judged by the state it arrived under"
        );
        let ogm = poll_ogm_bytes(&mut peer);
        feed(&mut node, readmitted, &ogm);
        assert!(
            has_link_quality_row(&node, readmitted),
            "a re-admitted node's link quality must be measured again"
        );
    }

    /// A revoked node carries no data, including data it is only relaying.
    ///
    /// The gate is on the *link source*, so a frame a revoked node forwards on
    /// behalf of an honest originator is dropped along with the ones it
    /// originates. That is the intended reading — a revoked node is off the
    /// mesh, not merely unable to speak for itself — and it is worth pinning
    /// down, because the frame here is signed by nobody and originated by
    /// somebody perfectly legitimate.
    ///
    /// Not a claim that the data plane is authenticated: it is not, and an
    /// outsider spoofing `frame.src` still gets through until the pairwise tag
    /// lands (§4 of `docs/design/implemented/09-mesh-auth-gaps.md`). This
    /// closes the case where the node is *known*, which is the one revocation
    /// is about.
    #[test]
    fn a_revoked_relay_carries_no_data_frame() {
        const INNER: &[u8] = &[0x45, 0x00, 0x00, 0x1c, 0xde, 0xad];
        let relay = mac(9);

        let mut payload = Vec::new();
        let hdr = BatmanBroadcastPacket {
            packet_type: BatmanPacketType::Bcast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            seqno: 7u32.to_be(),
            // Originated by an honest third party — only the relay is revoked.
            orig: mac(3),
        };
        payload.extend_from_slice(hdr.as_bytes());
        payload.extend_from_slice(INNER);
        let bytes = link_frame(relay, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut node = router_with_auth(&authority, 1);
        let record = authority.revoke(relay, 50, 1_000_000);
        assert!(node.ingest_revocation(&record, Duration::ZERO));

        let mut tx = [0u8; 256];
        let outcome = node.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        assert!(
            outcome.forward.is_none(),
            "a revoked node's relayed frame must not be re-flooded"
        );
        assert!(
            outcome.deliver_local.is_none(),
            "a revoked node's relayed frame must not be delivered to the host"
        );
        assert!(
            !has_link_quality_row(&node, relay),
            "and it must not restore the relay's link-quality row on the way past"
        );
    }
}

#[cfg(test)]
mod lazy_cert_distribution_switchover {
    //! `Config::lazy_cert_distribution` / `CentralRouter::set_lazy_cert_distribution`
    //! switch what a node *emits* on its OGMs (full cert vs. fingerprint);
    //! receiving already tolerates both unconditionally (Phase 3).

    use super::*;
    use batman::wire::TvlvType;
    use batman::wire::find_tvlv;
    use interfaces::frame::Mac;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Keypair;

    /// The address the identity seeded with `n` derives.
    ///
    /// Since the key↔address binding (design 09 §5) a certificate's subject is
    /// the address its key derives, so this module pairs `mac(n)` with the
    /// keypair seeded `n` rather than numbering addresses independently.
    fn mac(n: u8) -> Mac {
        wayfinder_auth::Keypair::from_seed(&[n; 32]).derived_mac()
    }

    /// A router for the node seeded with `n`; its address is `mac(n)`, because
    /// a certificate's subject is the address its key derives (design 09 §5).
    fn router_with_auth(authority: &Authority, n: u8) -> CentralRouter {
        let m = mac(n);
        let kp = Keypair::from_seed(&[n; 32]);
        let cert = authority.issue_cert(m, kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut r = CentralRouter::new(m);
        let mut auth = crate::auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder_auth::Clocked::At(100),
        );
        r.set_auth(auth);
        r
    }

    /// With the flag off (the default), a router's OGMs still carry the full
    /// cert, exactly as before this feature existed.
    #[test]
    fn flag_off_emits_full_cert() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        let mut tx = [0u8; 1500];
        let ogm = a
            .poll(core::time::Duration::ZERO, 0, &mut tx)
            .unwrap()
            .payload;
        let hdr_len = core::mem::size_of::<batman::wire::BatmanOgmPacket>();
        assert!(find_tvlv(&ogm[hdr_len..], TvlvType::Cert).is_some());
        assert!(find_tvlv(&ogm[hdr_len..], TvlvType::CertFp).is_none());
    }

    /// With the flag on, a router's OGMs carry only the 8-byte fingerprint —
    /// zero cert bytes on the wire — once its certificate has been announced
    /// (design 39 §4.2).
    #[test]
    fn flag_on_emits_fingerprint_only() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        a.set_lazy_cert_distribution(true);
        a.auth_mut().unwrap().spend_cert_announcement();
        let mut tx = [0u8; 1500];
        let ogm = a
            .poll(core::time::Duration::ZERO, 0, &mut tx)
            .unwrap()
            .payload;
        let hdr_len = core::mem::size_of::<batman::wire::BatmanOgmPacket>();
        assert!(find_tvlv(&ogm[hdr_len..], TvlvType::Cert).is_none());
        assert!(find_tvlv(&ogm[hdr_len..], TvlvType::CertFp).is_some());
    }

    /// `apply_runtime_lazy_cert_distribution` has the same wire effect as the
    /// startup setter, but additionally marks `runtime_config_active` —
    /// distinguishing a live management-API override from startup wiring,
    /// which `set_lazy_cert_distribution` alone does not.
    #[test]
    fn apply_runtime_lazy_cert_distribution_marks_active_and_switches_emission() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        assert!(!a.runtime_config_active());

        a.apply_runtime_lazy_cert_distribution(true);
        assert!(a.runtime_config_active());
        // Past the full-certificate announcement (design 39 §4.2).
        a.auth_mut().unwrap().spend_cert_announcement();

        let mut tx = [0u8; 1500];
        let ogm = a
            .poll(core::time::Duration::ZERO, 0, &mut tx)
            .unwrap()
            .payload;
        let hdr_len = core::mem::size_of::<batman::wire::BatmanOgmPacket>();
        assert!(find_tvlv(&ogm[hdr_len..], TvlvType::Cert).is_none());
        assert!(find_tvlv(&ogm[hdr_len..], TvlvType::CertFp).is_some());
    }

    /// The two posture flags read back what was set, so the management API can
    /// report the state an operator is about to edit rather than guessing it.
    #[test]
    fn posture_flags_read_back_what_was_set() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        assert!(!a.require_auth());
        assert!(!a.lazy_cert_distribution());

        a.set_require_auth(true);
        a.set_lazy_cert_distribution(true);

        assert!(a.require_auth());
        assert!(a.lazy_cert_distribution());
    }

    /// `apply_runtime_require_auth` mirrors the lazy-cert counterpart: same
    /// effect as the startup setter, plus the `runtime_config_active` mark that
    /// distinguishes a live override from startup wiring.
    #[test]
    fn apply_runtime_require_auth_marks_active() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        assert!(!a.runtime_config_active());

        a.apply_runtime_require_auth(true);

        assert!(a.require_auth());
        assert!(a.runtime_config_active());
    }

    /// A node with a cert installed does not go inert when the fail-closed
    /// gate is turned on — `auth_locked` is the *bootstrap* gate (required and
    /// no cert), not a second switch that takes an enrolled node off the mesh.
    #[test]
    fn requiring_auth_does_not_lock_a_node_that_holds_a_cert() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);

        a.apply_runtime_require_auth(true);

        assert!(!a.auth_locked(), "an enrolled node keeps routing");
    }

    /// If the transmit buffer is too small to append the cert/fingerprint +
    /// signature, `poll` must suppress the emission entirely — never fall
    /// back to broadcasting the un-augmented, unsigned OGM the engine wrote.
    /// Fail closed on the exact guarantee auth exists to provide, not open.
    #[test]
    fn augmentation_failure_suppresses_emission_rather_than_broadcasting_unsigned() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        let hdr_len = core::mem::size_of::<batman::wire::BatmanOgmPacket>();
        // Room for the bare OGM header only — nowhere near enough for a
        // cert/fingerprint plus a 64-byte signature.
        let mut tx = vec![0u8; hdr_len + 8];
        assert!(
            a.poll(core::time::Duration::ZERO, 0, &mut tx).is_none(),
            "must suppress emission rather than broadcast an unsigned OGM"
        );

        // Same for the lazy path.
        a.set_lazy_cert_distribution(true);
        assert!(a.poll(core::time::Duration::ZERO, 0, &mut tx).is_none());
    }

    /// A link too small for the certificate and signature fails augmentation
    /// on every OGM interval for the life of the node, and that is
    /// configuration, not news: the first failure is a `warn!`, every later
    /// one a `trace!` naming the interface (design 45 §3.4).
    #[test]
    #[tracing_test::traced_test]
    fn a_repeated_augmentation_failure_warns_once() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut a = router_with_auth(&authority, 1);
        let hdr_len = core::mem::size_of::<batman::wire::BatmanOgmPacket>();
        let mut tx = vec![0u8; hdr_len + 8];
        for _ in 0..3 {
            assert!(a.poll(core::time::Duration::ZERO, 1, &mut tx).is_none());
        }

        logs_assert(|lines: &[&str]| {
            let failures: Vec<&&str> = lines
                .iter()
                .filter(|l| l.contains("augmentation failed"))
                .collect();
            let warns = failures.iter().filter(|l| l.contains("WARN")).count();
            let traces = failures
                .iter()
                .filter(|l| l.contains("TRACE") && l.contains("iface_idx=1"))
                .count();
            if (warns, traces) == (1, 2) {
                Ok(())
            } else {
                Err(format!(
                    "expected 1 warn and 2 traces, got {warns} and {traces}: {failures:?}"
                ))
            }
        });
    }
}

#[cfg(test)]
mod link_features_tests {
    //! Per-link participation gating (`LinkFeatures`): receive gates drop a
    //! traffic class on ingress, and `link_may_tx` reports the transmit gates
    //! the driver fan-out consults.
    use super::*;
    use crate::features::LinkFeatures;
    use core::time::Duration;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// Build the raw bytes of a link frame `[dst][src][protocol be][payload]`.
    fn link_frame(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(dst.as_bytes());
        v.extend_from_slice(src.as_bytes());
        v.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// A bare 1-hop OGM payload from `orig` (header only, no TVLVs).
    fn ogm_payload(orig: Mac) -> Vec<u8> {
        batman::wire::BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 1u32.to_be(),
            orig,
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        }
        .as_bytes()
        .to_vec()
    }

    /// A flooded broadcast payload from `orig` carrying `inner`.
    fn bcast_payload(orig: Mac, inner: &[u8]) -> Vec<u8> {
        let mut v = BatmanBroadcastPacket {
            packet_type: BatmanPacketType::Bcast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            seqno: 1u32.to_be(),
            orig,
        }
        .as_bytes()
        .to_vec();
        v.extend_from_slice(inner);
        v
    }

    /// A unicast payload addressed to `dest` carrying `inner`.
    fn unicast_payload(dest: Mac, inner: &[u8]) -> Vec<u8> {
        let mut v = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest,
        }
        .as_bytes()
        .to_vec();
        v.extend_from_slice(inner);
        v
    }

    /// Feed a raw link frame arriving on `iface` into `r`, returning the
    /// outcome (which borrows `raw` and `tx`).
    fn feed<'r>(
        r: &mut CentralRouter,
        iface: usize,
        raw: &'r [u8],
        tx: &'r mut [u8],
    ) -> RxOutcome<'r, 'r> {
        let frame = LinkFrame::ref_from_bytes(raw).unwrap();
        r.handle_frame(Duration::ZERO, iface, frame, tx, &mut ())
    }

    /// An unconfigured interface reports full participation; every flag is set.
    #[test]
    fn unconfigured_interface_is_full_participation() {
        let r = CentralRouter::new(mac(1));
        let f = r.link_features(0);
        assert!(f.tx_ogm && f.rx_ogm && f.tx_data && f.rx_data);
        // Out-of-range index also defaults to full, never panics.
        let f = r.link_features(MAX_INTERFACES + 5);
        assert!(f.tx_ogm && f.rx_data);
    }

    /// An interface nobody named reports no name, so a consumer can tell an
    /// unnamed interface from one deliberately named — rather than being handed
    /// a fabricated default it can't distinguish from a configured one.
    #[test]
    fn unnamed_interface_has_no_name() {
        let r = CentralRouter::new(mac(1));
        assert_eq!(r.interface_name(0), None);
        // Out-of-range index also reports no name, never panics.
        assert_eq!(r.interface_name(MAX_INTERFACES + 5), None);
    }

    /// `set_interface_name` stores the name and widens the interface count, so a
    /// link named at wiring time is reported from startup — the same
    /// registration contract as `set_link_features`.
    #[test]
    fn set_interface_name_stores_and_registers() {
        let mut r = CentralRouter::new(mac(1));
        assert_eq!(r.num_interfaces(), 0);
        r.set_interface_name(2, "lora0");
        assert_eq!(r.interface_name(2), Some("lora0"));
        assert_eq!(
            r.num_interfaces(),
            3,
            "iface_count widened to cover index 2"
        );
        // Naming is replacement, not accumulation: the last name wins.
        r.set_interface_name(2, "lora-relay");
        assert_eq!(r.interface_name(2), Some("lora-relay"));
    }

    /// An empty name clears the interface back to unnamed rather than storing a
    /// blank label the UI would render as an empty cell.
    #[test]
    fn empty_interface_name_clears_it() {
        let mut r = CentralRouter::new(mac(1));
        r.set_interface_name(0, "wlan0");
        r.set_interface_name(0, "");
        assert_eq!(r.interface_name(0), None);
    }

    /// A name longer than the router's fixed-capacity store is truncated rather
    /// than dropped: a label is display metadata, so a too-long one should still
    /// identify the interface instead of leaving it anonymous.
    #[test]
    fn set_interface_name_truncates_overlong_name() {
        let mut r = CentralRouter::new(mac(1));
        let long = "a".repeat(MAX_INTERFACE_NAME_LEN + 7);
        r.set_interface_name(0, &long);
        assert_eq!(
            r.interface_name(0),
            Some(&long[..MAX_INTERFACE_NAME_LEN]),
            "kept the leading MAX_INTERFACE_NAME_LEN bytes"
        );
    }

    /// Truncation splits on a UTF-8 character boundary, never mid-codepoint — a
    /// name is a `&str` all the way out to the management API, so a byte-wise
    /// cut would be unrepresentable.
    #[test]
    fn set_interface_name_truncates_on_char_boundary() {
        let mut r = CentralRouter::new(mac(1));
        // 2-byte codepoints repeated past the cap: with an odd byte remaining,
        // one codepoint lands astride the cut.
        let wide = "é".repeat(MAX_INTERFACE_NAME_LEN);
        r.set_interface_name(0, &wide);
        let stored = r.interface_name(0).unwrap();
        assert!(stored.len() <= MAX_INTERFACE_NAME_LEN);
        assert!(wide.starts_with(stored), "a prefix of the requested name");
        assert!(!stored.is_empty(), "kept as much as fits");
    }

    /// Naming an interface the router can't track is a no-op rather than a
    /// panic, matching `set_link_features`' out-of-range behavior.
    #[test]
    fn set_interface_name_ignores_out_of_range_index() {
        let mut r = CentralRouter::new(mac(1));
        r.set_interface_name(MAX_INTERFACES, "nope");
        assert_eq!(r.num_interfaces(), 0, "no interface registered");
        assert_eq!(r.interface_name(MAX_INTERFACES), None);
    }

    /// `set_link_features` stores the features and widens the interface count so
    /// the interface is reported from registration.
    #[test]
    fn set_link_features_stores_and_registers() {
        let mut r = CentralRouter::new(mac(1));
        assert_eq!(r.num_interfaces(), 0);
        let f = LinkFeatures {
            tx_ogm: false,
            ..Default::default()
        };
        r.set_link_features(2, f);
        assert!(!r.link_features(2).tx_ogm);
        assert!(r.link_features(2).rx_ogm, "unset flags stay on");
        assert_eq!(
            r.num_interfaces(),
            3,
            "iface_count widened to cover index 2"
        );
    }

    /// Design 46's packet types.
    const DELIVERY_TYPES: [BatmanPacketType; 4] = [
        BatmanPacketType::UnicastTracked,
        BatmanPacketType::UnicastTrackedOpen,
        BatmanPacketType::DeliveryReport,
        BatmanPacketType::DeliveryReportOpen,
    ];

    /// A packet of one of [`DELIVERY_TYPES`] from node 2 to node 1, with
    /// `payload` after a zeroed remainder of its header.
    fn delivery_frame(ty: BatmanPacketType, payload: &[u8]) -> Vec<u8> {
        let header = match ty {
            BatmanPacketType::UnicastTracked => 31,
            BatmanPacketType::UnicastTrackedOpen => 23,
            BatmanPacketType::DeliveryReport => 47,
            _ => 31,
        };
        let mut packet = vec![ty.as_u8(), BATMAN_VERSION, 50];
        packet.extend_from_slice(&mac(1).0);
        packet.resize(header, 0);
        packet.extend_from_slice(payload);
        let mut frame = Vec::new();
        frame.extend_from_slice(&mac(1).0);
        frame.extend_from_slice(&mac(2).0);
        frame.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        frame.extend_from_slice(&packet);
        frame
    }

    /// Tracked data reaches the host with its whole header stripped, and a
    /// report never does: it is the router's own, and a host would read it as a
    /// junk Ethernet frame.
    #[test]
    fn tracked_data_is_delivered_and_a_report_is_not() {
        for ty in DELIVERY_TYPES {
            let mut r = CentralRouter::new(mac(1));
            let bytes = delivery_frame(ty, b"inner");
            let mut tx = [0u8; 256];
            let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
            let out = r.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
            let want = match ty {
                BatmanPacketType::UnicastTracked | BatmanPacketType::UnicastTrackedOpen => {
                    Some(&b"inner"[..])
                }
                _ => None,
            };
            assert_eq!(out.deliver_local, want, "{ty:?}");
            assert!(out.forward.is_none(), "{ty:?}");
        }
    }

    /// A link set to carry no data accepts neither the data nor the reports.
    #[test]
    fn rx_data_off_drops_tracked_data_and_reports() {
        for ty in DELIVERY_TYPES {
            let mut r = CentralRouter::new(mac(1));
            r.set_link_features(
                0,
                LinkFeatures {
                    rx_data: false,
                    ..Default::default()
                },
            );
            let bytes = delivery_frame(ty, b"inner");
            let mut tx = [0u8; 256];
            let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
            let out = r.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
            assert!(out.deliver_local.is_none(), "{ty:?}");
        }
    }

    /// `features_may_tx`, the feature half of `link_may_tx`, maps each BATMAN sub-type to its transmit gate; cert-control
    /// and unknown sub-types are always permitted.
    #[test]
    fn link_may_tx_maps_subtype_to_gate() {
        let mut r = CentralRouter::new(mac(1));
        let f = LinkFeatures {
            tx_ogm: false,
            rx_ogm: true,
            tx_data: false,
            rx_data: true,
            ..Default::default()
        };
        r.set_link_features(0, f);
        assert!(
            !r.features_may_tx(0, Some(BatmanPacketType::Ogm)),
            "tx_ogm gates OGM"
        );
        assert!(
            !r.features_may_tx(0, Some(BatmanPacketType::Bcast)),
            "tx_data gates BCAST"
        );
        assert!(
            !r.features_may_tx(0, Some(BatmanPacketType::Unicast)),
            "tx_data gates UNICAST"
        );
        assert!(
            !r.features_may_tx(0, Some(BatmanPacketType::Mcast)),
            "tx_data gates MCAST"
        );
        assert!(
            !r.features_may_tx(0, Some(BatmanPacketType::NextHopChallenge)),
            "tx_data gates a next-hop challenge: a link that never carries data \
             can never need a proven next hop, so proving one there is pure \
             airtime on a link an operator asked to stay quiet"
        );
        assert!(
            r.features_may_tx(0, Some(BatmanPacketType::NextHopResponse)),
            "tx_data does not gate a next-hop response: it proves this node \
             for data sent into it, which rx_data gates"
        );
        for ty in DELIVERY_TYPES {
            assert!(
                !r.features_may_tx(0, Some(ty)),
                "tx_data gates {ty:?}: it is data, or exists only because data flows"
            );
            assert!(r.features_may_tx(1, Some(ty)));
        }
        assert!(
            r.features_may_tx(0, Some(BatmanPacketType::CertReq)),
            "cert-control always allowed"
        );
        assert!(r.features_may_tx(0, None), "unknown sub-type allowed");
        // A full (unconfigured) interface permits every class.
        assert!(r.features_may_tx(1, Some(BatmanPacketType::Ogm)));
        assert!(r.features_may_tx(1, Some(BatmanPacketType::Bcast)));
        assert!(r.features_may_tx(1, Some(BatmanPacketType::Unicast)));
    }

    /// A link set to `urgent` sends urgent data, control and what always
    /// passes, and nothing else (design 72 §3.2). `tx_data` still stops it all.
    #[test]
    fn tx_priority_min_sends_only_its_class_and_up() {
        use crate::class::Classified;
        use crate::class::TrafficClass::*;
        let c = |class, always_passes| Classified {
            class,
            always_passes,
        };
        let mut r = CentralRouter::new(mac(1));
        r.set_link_features(
            0,
            LinkFeatures {
                tx_priority_min: Some(Urgent),
                ..Default::default()
            },
        );
        let unicast = Some(BatmanPacketType::Unicast);
        assert!(r.link_may_tx(0, unicast, c(Urgent, false)));
        assert!(!r.link_may_tx(0, unicast, c(Normal, false)), "unmarked");
        assert!(!r.link_may_tx(0, unicast, c(Bulk, false)));
        assert!(
            r.link_may_tx(0, Some(BatmanPacketType::Bcast), c(Normal, true)),
            "a relayed ARP request is normal and still passes"
        );
        assert!(r.link_may_tx(0, Some(BatmanPacketType::Ogm), Classified::CONTROL));

        r.set_link_features(
            1,
            LinkFeatures {
                tx_data: false,
                tx_priority_min: Some(Bulk),
                ..Default::default()
            },
        );
        assert!(!r.link_may_tx(1, unicast, c(Urgent, false)));
        assert!(!r.link_may_tx(1, unicast, c(Normal, true)));
    }

    /// A frame held below a link's lowest class is counted for that link and
    /// class (design 72 §3.6). One the features stop, or one that always
    /// passes, is not.
    #[test]
    fn a_frame_below_the_lowest_class_is_counted_per_link_and_class() {
        use crate::class::Classified;
        use crate::class::TrafficClass::*;
        use crate::load::ClassDrops;
        let c = |class, always_passes| Classified {
            class,
            always_passes,
        };
        let mut r = CentralRouter::new(mac(1));
        let urgent = LinkFeatures {
            tx_priority_min: Some(Urgent),
            ..Default::default()
        };
        r.set_link_features(0, urgent);
        r.set_link_features(
            1,
            LinkFeatures {
                tx_data: false,
                ..urgent
            },
        );
        let unicast = Some(BatmanPacketType::Unicast);
        assert!(!r.gate_tx(0, unicast, c(Normal, false)));
        assert!(!r.gate_tx(0, unicast, c(Normal, false)));
        assert!(!r.gate_tx(0, unicast, c(Bulk, false)));
        assert!(r.gate_tx(0, unicast, c(Urgent, false)));
        assert!(r.gate_tx(0, Some(BatmanPacketType::Bcast), c(Normal, true)));
        assert!(!r.gate_tx(1, unicast, c(Normal, false)), "tx_data off");
        // Past the interfaces the router tracks: as `link_may_tx`, and no panic.
        assert_eq!(
            r.gate_tx(MAX_INTERFACES, unicast, c(Bulk, false)),
            r.link_may_tx(MAX_INTERFACES, unicast, c(Bulk, false))
        );

        assert_eq!(
            r.interface_class_drops(0),
            Some(ClassDrops { bulk: 1, normal: 2 })
        );
        assert_eq!(
            r.interface_class_drops(1),
            Some(ClassDrops::default()),
            "stopped by tx_data, not by its class"
        );
        assert_eq!(r.interface_class_drops(r.num_interfaces()), None);
    }

    /// Unset, the lowest class is `normal` on a slow link and `bulk` elsewhere
    /// (design 72 §3.2); a set one wins on any link.
    #[test]
    fn tx_priority_min_defaults_by_link_speed() {
        use crate::class::TrafficClass::*;
        use crate::link::LinkSpeed;
        let mut r = CentralRouter::new(mac(1));
        r.set_link_speed(0, LinkSpeed::Slow);
        r.set_link_speed(1, LinkSpeed::Fast);
        assert_eq!(r.tx_priority_min(0), Normal);
        assert_eq!(r.tx_priority_min(1), Bulk);
        assert_eq!(r.tx_priority_min(2), Bulk, "an undeclared link is medium");
        r.set_link_features(
            0,
            LinkFeatures {
                tx_priority_min: Some(Bulk),
                ..Default::default()
            },
        );
        assert_eq!(r.tx_priority_min(0), Bulk);
    }

    /// A broadcast is this node's own when it names this node as its origin;
    /// any other is relayed, and so at most normal (design 72 §3.1).
    #[test]
    fn classify_reads_a_broadcast_by_its_origin() {
        use crate::class::TrafficClass;
        let ef = {
            let mut f = vec![0xff; 6];
            f.extend_from_slice(mac(1).as_bytes());
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            let mut ip = [0u8; 20];
            ip[0] = 0x45;
            ip[1] = 46 << 2;
            f.extend_from_slice(&ip);
            f
        };
        let bcast = |orig: Mac| {
            let h = BatmanBroadcastPacket {
                packet_type: BatmanPacketType::Bcast.as_u8(),
                version: BATMAN_VERSION,
                ttl: 50,
                seqno: 1u32.to_be(),
                orig,
            };
            [h.as_bytes(), &ef].concat()
        };
        let r = CentralRouter::new(mac(1));
        assert_eq!(r.classify(&bcast(mac(1))).class, TrafficClass::Urgent);
        assert_eq!(r.classify(&bcast(mac(9))).class, TrafficClass::Normal);
        let unicast = BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(2),
        };
        assert_eq!(
            r.classify(&[unicast.as_bytes(), &ef].concat()).class,
            TrafficClass::Urgent
        );
    }

    /// `apply_runtime_link_features` overrides a registered interface, marks the
    /// router as running a runtime override, and takes effect immediately; an
    /// out-of-range index is rejected without marking the override active.
    #[test]
    fn apply_runtime_link_features_gates_on_registration() {
        let mut r = CentralRouter::new(mac(1));
        // Register interface 0 (via its OGM schedule), like startup wiring.
        r.configure_interface_ogm(
            0,
            Duration::from_secs(1),
            Duration::from_secs(8),
            Duration::ZERO,
        );
        assert_eq!(r.num_interfaces(), 1);
        assert!(!r.runtime_config_active());

        let f = LinkFeatures {
            tx_ogm: false,
            ..Default::default()
        };
        assert!(
            r.apply_runtime_link_features(0, f, Duration::ZERO),
            "registered iface accepted"
        );
        assert!(!r.link_features(0).tx_ogm, "override took effect");
        assert!(
            r.runtime_config_active(),
            "marked as running a runtime override"
        );

        // An unregistered index is rejected and does not further mutate state.
        assert!(!r.apply_runtime_link_features(9, LinkFeatures::default(), Duration::ZERO));
    }

    /// An `OgmEcho` is this node's answer to an OGM, so `tx_ogm` gates it.
    #[test]
    fn tx_ogm_gates_the_ogm_echo() {
        let mut r = CentralRouter::new(mac(1));
        r.set_link_features(
            0,
            LinkFeatures {
                tx_ogm: false,
                ..Default::default()
            },
        );
        assert!(!r.features_may_tx(0, Some(BatmanPacketType::OgmEcho)));
        assert!(r.features_may_tx(1, Some(BatmanPacketType::OgmEcho)));
    }

    /// A re-flood offers a route through this node, and an echo verifies the
    /// link for one (design 30), so a link that takes no data in carries
    /// neither.
    #[test]
    fn rx_data_off_withholds_refloods_and_echoes() {
        let mut r = CentralRouter::new(mac(1));
        r.set_link_features(
            0,
            LinkFeatures {
                rx_data: false,
                ..Default::default()
            },
        );
        assert!(!r.features_may_tx(0, Some(BatmanPacketType::Ogm)));
        assert!(!r.features_may_tx(0, Some(BatmanPacketType::OgmEcho)));
        assert!(r.features_may_tx(1, Some(BatmanPacketType::Ogm)));
        assert!(r.features_may_tx(1, Some(BatmanPacketType::OgmEcho)));
    }

    /// A next-hop response proves to the challenger that it may send data
    /// through this node over the link, so a link that takes no data in sends
    /// none (wf-69ls). This node may still challenge there: it sends data out.
    #[test]
    fn rx_data_off_withholds_the_next_hop_response() {
        let mut r = CentralRouter::new(mac(1));
        r.set_link_features(
            0,
            LinkFeatures {
                rx_data: false,
                ..Default::default()
            },
        );
        assert!(!r.features_may_tx(0, Some(BatmanPacketType::NextHopResponse)));
        assert!(r.features_may_tx(0, Some(BatmanPacketType::NextHopChallenge)));
        assert!(r.features_may_tx(1, Some(BatmanPacketType::NextHopResponse)));
    }

    /// Egress goes to an interface the neighbor has shown it hears, however
    /// much louder it is heard on another.
    #[test]
    fn egress_prefers_a_verified_interface_over_a_stronger_one() {
        let mut r = CentralRouter::new(mac(1));
        r.batman.note_exempt(mac(2), 0);
        let raw = link_frame(Mac::BROADCAST, mac(2), &ogm_payload(mac(2)));
        let frame = LinkFrame::ref_from_bytes(&raw).unwrap();
        let mut tx = [0u8; 1500];
        for (iface, quality) in [(0, 40), (1, 250)] {
            let metrics = interfaces::link::LinkMetrics {
                quality: Some(quality),
                ..Default::default()
            };
            r.handle_frame_with_metrics(Duration::ZERO, iface, frame, metrics, &mut tx, &mut ());
        }
        assert_eq!(
            r.get_egress_interface(Duration::ZERO, mac(2)),
            Some(EgressInterface::Interface(0))
        );
        assert_eq!(
            r.resolve_route(Duration::ZERO, mac(2)).1,
            Some(EgressInterface::Interface(0))
        );
        assert_eq!(r.unverified_neighbor_count(), 0);
        // Sending OGMs there again, at runtime, means evidence is wanted again.
        let silent = LinkFeatures {
            tx_ogm: false,
            ..Default::default()
        };
        assert!(r.apply_runtime_link_features(0, silent, Duration::ZERO));
        assert!(r.apply_runtime_link_features(0, LinkFeatures::default(), Duration::ZERO));
        assert_eq!(r.unverified_neighbor_count(), 1);
    }

    /// An OGM arriving on a link with `rx_ogm` disabled is dropped before the
    /// engine sees it — no originator is learned, so the link can never become a
    /// transit next hop. With `rx_ogm` on (the default), the same OGM is learned.
    #[test]
    fn rx_ogm_gate_drops_incoming_ogm() {
        let payload = ogm_payload(mac(2));
        let raw = link_frame(Mac::BROADCAST, mac(2), &payload);

        // Default (rx_ogm on): the OGM is learned.
        let mut on = CentralRouter::new(mac(1));
        let mut tx = [0u8; 1500];
        feed(&mut on, 0, &raw, &mut tx);
        assert_eq!(on.originator_count(), 1, "rx_ogm on: OGM learned");

        // rx_ogm off on iface 0: dropped, nothing learned.
        let mut off = CentralRouter::new(mac(1));
        let f = LinkFeatures {
            rx_ogm: false,
            ..Default::default()
        };
        off.set_link_features(0, f);
        let mut tx = [0u8; 1500];
        let out = feed(&mut off, 0, &raw, &mut tx);
        assert_eq!(off.originator_count(), 0, "rx_ogm off: OGM dropped");
        // Nothing is learned or re-flooded, but a direct OGM is still answered,
        // so a sender on an open mesh learns it is heard (design 30 §3.3).
        let echo = out.forward.expect("a direct OGM is echoed");
        assert_eq!(echo.payload[0], BatmanPacketType::OgmEcho.as_u8());
        assert_eq!(echo.payload.len(), 12);
        assert!(out.deliver_local.is_none());
    }

    /// Data-plane frames (broadcast and directed unicast) arriving on a link
    /// with `rx_data` disabled are dropped — not delivered, not re-flooded. With
    /// the default they are delivered.
    #[test]
    fn rx_data_gate_drops_incoming_data() {
        let bcast = link_frame(
            Mac::BROADCAST,
            mac(2),
            &bcast_payload(mac(2), &[0xDE, 0xAD, 0xBE, 0xEF]),
        );
        // A unicast addressed to this node (mac 1).
        let unicast = link_frame(
            mac(1),
            mac(2),
            &unicast_payload(mac(1), &[0x01, 0x02, 0x03]),
        );

        // Default (rx_data on): both are delivered locally.
        for raw in [&bcast, &unicast] {
            let mut on = CentralRouter::new(mac(1));
            let mut tx = [0u8; 1500];
            let out = feed(&mut on, 0, raw, &mut tx);
            assert!(out.deliver_local.is_some(), "rx_data on: delivered");
        }

        // rx_data off on iface 0: both classes dropped before the engine.
        for raw in [&bcast, &unicast] {
            let mut off = CentralRouter::new(mac(1));
            off.set_link_features(
                0,
                LinkFeatures {
                    rx_data: false,
                    ..Default::default()
                },
            );
            let mut tx = [0u8; 1500];
            let out = feed(&mut off, 0, raw, &mut tx);
            assert!(
                out.forward.is_none() && out.deliver_local.is_none(),
                "rx_data off: data frame dropped"
            );
        }
    }

    /// An OGM heard on a `tx_data`-off link is *learned* (so it is visible
    /// locally) but *not re-flooded* — the node never advertises a route to
    /// nodes it could not deliver to. With `tx_data` on, the same OGM is
    /// re-flooded (advertised). This is the anti-black-hole rule for a read-only
    /// front.
    #[test]
    fn tx_data_off_link_learns_but_does_not_readvertise_ogm() {
        let raw = link_frame(Mac::BROADCAST, mac(2), &ogm_payload(mac(2)));

        // tx_data on (default): the OGM is learned and re-flooded (advertised).
        let mut advertises = CentralRouter::new(mac(1));
        advertises.batman.note_exempt(mac(2), 0);
        let mut tx = [0u8; 1500];
        let out = feed(&mut advertises, 0, &raw, &mut tx);
        assert_eq!(advertises.originator_count(), 1, "originator learned");
        assert_eq!(
            out.forward.expect("tx_data on: OGM re-flooded").payload[0],
            BatmanPacketType::Ogm.as_u8()
        );

        // tx_data off: still learned (local visibility), but not re-flooded.
        let mut readonly = CentralRouter::new(mac(1));
        readonly.set_link_features(
            0,
            LinkFeatures {
                tx_data: false,
                ..Default::default()
            },
        );
        readonly.batman.note_exempt(mac(2), 0);
        let mut tx = [0u8; 1500];
        let out = feed(&mut readonly, 0, &raw, &mut tx);
        assert_eq!(
            readonly.originator_count(),
            1,
            "tx_data off: originator still learned for local visibility"
        );
        // No re-flood; the echo answers in its place and advertises nothing.
        assert_eq!(
            out.forward.expect("tx_data off: echoed").payload[0],
            BatmanPacketType::OgmEcho.as_u8(),
            "tx_data off: OGM not re-advertised, so no peer black-holes"
        );
    }
}

#[cfg(test)]
mod self_revocation {
    //! What this node does when it hears a revocation naming *itself*: clear
    //! its membership certificate and trust anchor, go inert, and stay that
    //! way until an authority re-admits it.
    //!
    //! The router half. `auth/revocation.rs` covers which records latch (the
    //! four gates);
    //! these cover what the router does once one has.

    use super::*;
    use interfaces::frame::Mac;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Keypair;

    /// The address the identity seeded with `n` derives.
    ///
    /// Since the key↔address binding (design 09 §5) a certificate's subject is
    /// the address its key derives, so this module pairs `mac(n)` with the
    /// keypair seeded `n` rather than numbering addresses independently.
    fn mac(n: u8) -> Mac {
        wayfinder_auth::Keypair::from_seed(&[n; 32]).derived_mac()
    }

    /// A router enrolled under `authority`, holding a certificate for `m`
    /// issued at `issued_at`, with its clock at `now`.
    fn enrolled(
        authority: &Authority,
        seed: u8,
        m: Mac,
        issued_at: u64,
        now: u64,
    ) -> CentralRouter {
        let kp = Keypair::from_seed(&[seed; 32]);
        let cert = authority.issue_cert(m, kp.ed_pubkey(), kp.x_pubkey(), issued_at, 100_000);
        let mut router: CentralRouter = CentralRouter::new(m);
        router.set_auth(auth::OgmAuth::new(kp, cert, authority.trust_anchor()));
        router.auth_mut().unwrap().set_time(
            core::time::Duration::from_secs(now),
            wayfinder_auth::Clocked::At(now),
        );
        router
    }

    /// Ingesting a revocation of this node drops the whole auth state — the
    /// certificate, the trust anchor, the cached neighbour keys and the replay
    /// counters go together, because every one of them was minted under a
    /// membership this node no longer holds.
    #[test]
    fn clears_the_certificate_and_the_trust_anchor() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = enrolled(&authority, 2, mac(2), 0, 700);
        assert!(router.auth().is_some());

        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, core::time::Duration::from_secs(1));

        assert!(
            router.auth().is_none(),
            "a revoked node holds no certificate and no anchor"
        );
        assert!(router.self_revoked());
    }

    /// The lock must not depend on `require_auth`.
    ///
    /// This is the trap the whole design turns on: clearing `auth` on a node
    /// configured `require_auth: false` would drop it back into *open,
    /// unauthenticated* routing — the OGM verification gate is skipped
    /// entirely when there is no auth state — leaving it more permissive after
    /// the revocation than before it.
    #[test]
    fn locks_the_router_even_when_auth_is_not_required() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = enrolled(&authority, 2, mac(2), 0, 700);
        router.set_require_auth(false);
        assert!(!router.auth_locked());

        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, core::time::Duration::from_secs(1));

        assert!(
            router.auth_locked(),
            "a revoked node is inert regardless of the configured posture"
        );
        let mut tx = [0u8; 512];
        assert!(
            router
                .poll(core::time::Duration::from_secs(60), 0, &mut tx)
                .is_none(),
            "and originates nothing"
        );
    }

    /// The record this node was revoked by is reported to the host layer
    /// exactly once, so it can be persisted and alarmed on without the
    /// `no_std` core touching either.
    #[test]
    fn reports_the_record_to_the_host_layer_once() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = enrolled(&authority, 2, mac(2), 0, 700);

        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, core::time::Duration::from_secs(1));

        let reported = router.take_self_revocation().expect("reported");
        assert_eq!(reported.node_mac, mac(2).0);
        assert!(router.take_self_revocation().is_none(), "drained once");
    }

    /// Re-admission: a certificate issued after the revocation instant unlocks
    /// the node, because the record no longer cancels what it holds.
    #[test]
    fn a_newer_certificate_unlocks_the_node() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = enrolled(&authority, 2, mac(2), 0, 700);
        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, core::time::Duration::from_secs(1));
        assert!(router.auth_locked());

        let kp = Keypair::from_seed(&[2; 32]);
        let readmitted = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 600, 100_000);
        assert!(!router.self_revocation_cancels(&readmitted));
        router.set_auth(auth::OgmAuth::new(kp, readmitted, authority.trust_anchor()));

        assert!(
            !router.self_revoked(),
            "the latch is cleared by re-admission"
        );
        assert!(!router.auth_locked());
    }

    /// Re-installing a certificate the record still cancels does *not* unlock
    /// the node. Peers would drop it anyway, so a node that reported itself
    /// enrolled here would be lying about being on the mesh.
    #[test]
    fn a_cancelled_certificate_does_not_unlock_the_node() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = enrolled(&authority, 2, mac(2), 0, 700);
        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, core::time::Duration::from_secs(1));

        let kp = Keypair::from_seed(&[2; 32]);
        let same_era = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 100, 100_000);
        assert!(
            router.self_revocation_cancels(&same_era),
            "the caller can tell before installing it"
        );
        router.set_auth(auth::OgmAuth::new(kp, same_era, authority.trust_anchor()));
        assert!(router.auth_locked(), "still inert");
    }

    /// A latched node holding a certificate the record still cancels is
    /// unlocked by a later install of the same identity that survives it.
    ///
    /// The cancelled install above leaves this node with auth state *and* the
    /// latch, so the next install for the same key and anchor would match the
    /// in-place renewal path. That path does not judge the router's latch,
    /// so it must not be taken: the node would stay inert holding a
    /// certificate its peers accept.
    #[test]
    fn a_re_admission_after_a_cancelled_install_unlocks_the_node() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = enrolled(&authority, 2, mac(2), 0, 700);
        let record = authority.revoke(mac(2), 500, 100_000);
        router.ingest_revocation(&record, core::time::Duration::from_secs(1));
        let kp = Keypair::from_seed(&[2; 32]);
        let same_era = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 100, 100_000);
        router.set_auth(auth::OgmAuth::new(kp, same_era, authority.trust_anchor()));
        assert!(
            router.auth().is_some() && router.self_revoked(),
            "setup: auth installed while still latched"
        );

        let kp = Keypair::from_seed(&[2; 32]);
        let readmitted = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 600, 100_000);
        router.set_auth(auth::OgmAuth::new(kp, readmitted, authority.trust_anchor()));

        assert!(
            !router.self_revoked(),
            "the latch is cleared by re-admission"
        );
        assert!(!router.auth_locked());
    }

    /// The path that actually happens in the field: the record arrives in a
    /// peer's OGM tail, flooded with ordinary control traffic.
    ///
    /// The frame must also stop being processed. Without the early return it
    /// would fall through to the engine, and this node would install a route
    /// from — and possibly re-flood — one more OGM after going inert.
    #[test]
    fn arrives_in_an_ogm_tail_and_stops_the_frame() {
        use batman::wire::BatmanOgmPacket;
        use interfaces::frame::LinkFrame;
        use zerocopy::FromBytes;
        use zerocopy::IntoBytes;

        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        // The victim, and a peer that holds a revocation naming it.
        let mut victim = enrolled(&authority, 2, mac(2), 0, 700);
        let peer_kp = Keypair::from_seed(&[3; 32]);
        let peer_cert =
            authority.issue_cert(mac(3), peer_kp.ed_pubkey(), peer_kp.x_pubkey(), 0, 100_000);
        let mut peer = auth::OgmAuth::new(peer_kp, peer_cert, authority.trust_anchor());
        peer.set_time(
            core::time::Duration::from_secs(700),
            wayfinder_auth::Clocked::At(700),
        );
        assert!(peer.ingest_revocation(&authority.revoke(mac(2), 500, 100_000)));
        // Some neighbour lacks it.
        let (other, len) = auth::testutil::bare_ogm(mac(4), 1);
        peer.note_neighbor_hash(
            mac(4),
            0,
            core::time::Duration::from_secs(20),
            &other[..len],
        );

        // The peer's next OGM carries it.
        let ogm = BatmanOgmPacket {
            packet_type: batman::wire::BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            flags: 0,
            seqno: 7u32.to_be(),
            orig: mac(3),
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        let hdr = core::mem::size_of::<BatmanOgmPacket>();
        let mut payload = vec![0u8; 1024];
        payload[..hdr].copy_from_slice(ogm.as_bytes());
        let len = peer.augment_ogm(0, &mut payload, hdr).unwrap();
        payload.truncate(len);

        let mut frame_bytes = Vec::new();
        frame_bytes.extend_from_slice(&mac(2).0);
        frame_bytes.extend_from_slice(&mac(3).0);
        frame_bytes.extend_from_slice(&0x4305u16.to_be_bytes());
        frame_bytes.extend_from_slice(&payload);
        let frame = LinkFrame::ref_from_bytes(&frame_bytes).unwrap();

        let mut tx = [0u8; 1024];
        let out = victim.handle_frame(
            core::time::Duration::from_secs(1),
            0,
            frame,
            &mut tx,
            &mut (),
        );

        assert!(victim.self_revoked(), "the flooded record took effect");
        assert!(victim.auth().is_none());
        assert!(
            out.forward.is_none() && out.deliver_local.is_none(),
            "and the carrying frame goes no further"
        );
        assert_eq!(
            victim.originator_table().count(),
            0,
            "no route installed from an OGM heard after going inert"
        );
    }

    /// The boot-time path: a node re-reading a persisted record latches
    /// without ever ingesting one, so a restart does not undo the revocation.
    #[test]
    fn a_persisted_record_latches_at_startup() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router: CentralRouter = CentralRouter::new(mac(2));
        let record = authority.revoke(mac(2), 500, 100_000);

        router.note_self_revoked(record);

        assert!(router.self_revoked());
        assert!(router.auth_locked());
        assert!(
            router.take_self_revocation().is_none(),
            "already persisted by whoever restored it; nothing to report back"
        );
    }
}

#[cfg(test)]
mod ping_router {
    //! The router's half of reachability probing: originating probes on the
    //! session's cadence, answering somebody else's probe, and crediting the
    //! replies to our own.

    use super::*;
    use crate::ping::DEFAULT_PING_PAYLOAD;
    use crate::ping::MAX_PING_COUNT;
    use crate::ping::MAX_PING_PAYLOAD;
    use crate::ping::ProbeState;
    use batman::wire::BatmanEchoPacket;
    use batman::wire::BatmanOgmPacket;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    fn secs(n: u64) -> core::time::Duration {
        core::time::Duration::from_secs(n)
    }

    fn link_frame_bytes(src: u8, dst: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(mac(dst).as_bytes());
        v.extend_from_slice(mac(src).as_bytes());
        v.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// An unsigned OGM originated by `orig`, enough to give the router under
    /// test a route to it. Auth is off in these tests — what is being
    /// exercised is probe mechanics, not the control plane.
    fn ogm(orig: u8, seqno: u32, ttl: u8, tq: u8) -> Vec<u8> {
        BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: BATMAN_VERSION,
            ttl,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(orig),
            reserved: 0,
            tq,
            tvlv_len: 0,
        }
        .as_bytes()
        .to_vec()
    }

    /// Give `router` a route to node `orig`, learned from neighbour `via`.
    fn learn_route(router: &mut CentralRouter, orig: u8, via: u8) {
        let bytes = link_frame_bytes(via, 0xff, &ogm(orig, 1, 50, 255));
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 512];
        router.batman.note_exempt(mac(via), 0);
        router.handle_frame(core::time::Duration::ZERO, 0, frame, &mut tx, &mut ());
    }

    /// Feed `payload` to `router` as if it arrived from `src`, returning what
    /// the router wants forwarded.
    fn receive(
        router: &mut CentralRouter,
        now: core::time::Duration,
        src: u8,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let bytes = link_frame_bytes(src, 1, payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 512];
        let out = router.handle_frame(now, 0, frame, &mut tx, &mut ());
        out.forward.map(|f| f.payload.to_vec())
    }

    /// Build an `EchoRequest` addressed to `dest` from `orig`.
    fn echo_request(dest: u8, orig: u8, seqno: u16, hops: u8, pad: &[u8]) -> Vec<u8> {
        let hdr = BatmanEchoPacket {
            packet_type: BatmanPacketType::EchoRequest.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(dest),
            orig: mac(orig),
            seqno: seqno.to_be(),
            req_hops: 0,
            hops,
        };
        let mut v = hdr.as_bytes().to_vec();
        v.extend_from_slice(pad);
        v
    }

    // ---- originating ------------------------------------------------------

    /// Starting a session hands back a non-zero handle, and a second session
    /// gets a different one — which is the whole point of issuing them: a
    /// client polling with a displaced handle must be able to tell.
    #[test]
    fn each_session_gets_a_fresh_non_zero_handle() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let (first, _) = router.start_ping(Duration::ZERO, mac(9), 3, secs(1), secs(5), 16);
        assert_ne!(first, 0, "zero is how 'no session' is spelled");
        assert!(router.ping_session(first).is_some());

        let (second, _) = router.start_ping(Duration::ZERO, mac(8), 3, secs(1), secs(5), 16);
        assert_ne!(second, first);
        assert!(
            router.ping_session(first).is_none(),
            "the displaced session must not answer its old handle"
        );
        assert!(router.ping_session(second).is_some());
    }

    /// Zero means "use the node's default" for every optional setting, so a
    /// client can ask for a plain ping without restating `ping(8)`'s
    /// conventions, and outsized values are clamped rather than honoured.
    #[test]
    fn session_settings_are_defaulted_and_clamped() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));

        let (seq, _) =
            router.start_ping(Duration::ZERO, mac(9), 0, Duration::ZERO, Duration::ZERO, 0);
        let s = router.ping_session(seq).expect("session");
        assert_eq!(s.requested(), crate::ping::DEFAULT_PING_COUNT);
        assert_eq!(s.interval(), crate::ping::DEFAULT_PING_INTERVAL);
        assert_eq!(s.timeout(), crate::ping::DEFAULT_PING_TIMEOUT);
        assert_eq!(s.payload_len(), DEFAULT_PING_PAYLOAD);

        let (seq, _) =
            router.start_ping(Duration::ZERO, mac(9), u16::MAX, secs(1), secs(5), u16::MAX);
        let s = router.ping_session(seq).expect("session");
        assert_eq!(s.requested(), MAX_PING_COUNT);
        assert_eq!(s.payload_len(), MAX_PING_PAYLOAD);
    }

    /// The emission that makes a session real: a well-formed `EchoRequest`
    /// addressed to the next hop toward the target, carrying the session's
    /// pad, and paced so a second poll inside the interval emits nothing.
    #[test]
    fn poll_emits_one_paced_probe_toward_the_next_hop() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);

        let (seq, _) = router.start_ping(Duration::ZERO, mac(9), 3, secs(1), secs(5), 8);

        let mut tx = [0u8; 512];
        let frame = router.poll_ping(Duration::ZERO, &mut tx).expect("a probe");
        assert_eq!(
            frame.dst,
            mac(2),
            "addressed to the next hop, not the target"
        );
        assert_eq!(frame.protocol, ETH_P_BATMAN);

        let (hdr, pad) = BatmanEchoPacket::ref_from_prefix(frame.payload).unwrap();
        assert_eq!(hdr.packet_type, BatmanPacketType::EchoRequest.as_u8());
        assert_eq!(hdr.dest, mac(9), "the mesh routes it to the target");
        assert_eq!(hdr.orig, mac(1), "and knows who to answer");
        assert_eq!(u16::from_be(hdr.seqno), 0);
        assert_eq!(hdr.hops, 0, "no relay has counted itself yet");
        assert_eq!(pad.len(), 8);

        let mut tx = [0u8; 512];
        assert!(
            router
                .poll_ping(Duration::from_millis(500), &mut tx)
                .is_none(),
            "still inside the interval"
        );
        assert!(router.poll_ping(secs(1), &mut tx).is_some());
        assert_eq!(router.ping_session(seq).expect("session").sent(), 2);
    }

    /// A pad larger than the node's own transmit buffer is shrunk to fit rather
    /// than refusing the probe. An operator who names a size the link cannot
    /// carry should learn what the path does, not get nothing back.
    #[test]
    fn an_oversized_pad_is_shrunk_to_what_the_buffer_holds() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        let _ = router.start_ping(
            Duration::ZERO,
            mac(9),
            1,
            secs(1),
            secs(5),
            MAX_PING_PAYLOAD,
        );

        let hdr_len = core::mem::size_of::<BatmanEchoPacket>();
        let mut tx = [0u8; 32];
        let frame = router
            .poll_ping(Duration::ZERO, &mut tx)
            .expect("a probe still goes out");
        assert_eq!(
            frame.payload.len(),
            32,
            "the probe fills the buffer instead of being refused"
        );
        assert_eq!(frame.payload.len() - hdr_len, 32 - hdr_len);
    }

    /// A target with no route costs no airtime and is reported as such
    /// immediately, rather than making the operator wait out a timeout for an
    /// answer this node already knows is not coming.
    #[test]
    fn a_target_with_no_route_records_no_route_without_emitting() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        // Learn *of* node 9 without a live path to it, so `resolve_next_hop`
        // reports the route as known-but-unreachable rather than falling back
        // to addressing the target directly.
        learn_route(&mut router, 9, 2);

        let (seq, _) = router.start_ping(secs(3_600), mac(9), 1, secs(1), secs(5), 8);
        let mut tx = [0u8; 512];
        assert!(
            router.poll_ping(secs(3_600), &mut tx).is_none(),
            "nothing to send: the route has aged out"
        );

        let s = router.ping_session(seq).expect("session");
        assert_eq!(s.sent(), 1);
        assert_eq!(s.lost(), 1);
        assert_eq!(s.probes().next().expect("row").state, ProbeState::NoRoute);
    }

    /// A locked node originates nothing at all, probes included — the same
    /// fail-closed rule `poll` and `poll_challenge` follow.
    ///
    /// **And the session still converges.** Suppressing the emission without
    /// advancing the probe would leave `next_ping_after` reporting a deadline
    /// that can never be discharged, and every driver shell folds that into the
    /// sleep it waits on — so the node would spin at full tilt for as long as
    /// the lock lasted. Asserting only "nothing was emitted" is what let that
    /// through the first time.
    #[test]
    fn an_auth_locked_node_emits_no_probes_and_still_converges() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        router.set_require_auth(true);
        assert!(router.auth_locked());

        let (seq, _) = router.start_ping(Duration::ZERO, mac(9), 3, secs(1), secs(5), 8);
        let mut tx = [0u8; 512];

        let mut now = Duration::ZERO;
        for _ in 0..10 {
            assert!(
                router.poll_ping(now, &mut tx).is_none(),
                "nothing on the wire"
            );
            now += secs(1);
        }

        let s = router.ping_session(seq).expect("session");
        assert_eq!(s.sent(), 3, "every probe was accounted for");
        assert_eq!(s.lost(), 3);
        assert!(
            !s.active(),
            "the session finished rather than waiting forever"
        );
        assert_eq!(
            router.next_ping_after(now),
            None,
            "and stops reporting a deadline the driver would spin on"
        );
    }

    /// The deadline a sleeping driver folds into its `min`. Without it a probe
    /// waits for whatever else happens to wake the loop, which on a settled
    /// mesh is a full Trickle `i_max` — long enough for every probe to time
    /// out.
    #[test]
    fn next_ping_after_reports_the_sessions_deadline() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        assert_eq!(router.next_ping_after(Duration::ZERO), None, "no session");

        learn_route(&mut router, 9, 2);
        let _ = router.start_ping(Duration::ZERO, mac(9), 2, secs(1), secs(5), 8);
        assert_eq!(
            router.next_ping_after(Duration::ZERO),
            Some(Duration::ZERO),
            "the first probe is due at once"
        );

        let mut tx = [0u8; 512];
        router.poll_ping(Duration::ZERO, &mut tx).expect("a probe");
        assert_eq!(router.next_ping_after(Duration::ZERO), Some(secs(1)));
    }

    // ---- answering somebody else's probe ---------------------------------

    /// The responder half. A probe for us is answered with a reply addressed
    /// back toward the pinger, echoing the sequence number and pad so it can be
    /// matched, and freezing the request's hop count so the pinger learns the
    /// forward path length even though the reply travels its own way home.
    #[test]
    fn a_probe_for_this_node_is_answered() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);

        let probe = echo_request(1, 9, 42, 3, b"pad bytes");
        let out = receive(&mut router, secs(1), 2, &probe).expect("a reply");

        let (hdr, pad) = BatmanEchoPacket::ref_from_prefix(&out).unwrap();
        assert_eq!(hdr.packet_type, BatmanPacketType::EchoReply.as_u8());
        assert_eq!(hdr.dest, mac(9), "routed back to the pinger");
        assert_eq!(hdr.orig, mac(1), "from us");
        assert_eq!(u16::from_be(hdr.seqno), 42, "echoed so it can be matched");
        assert_eq!(hdr.req_hops, 3, "the request's path length, frozen");
        assert_eq!(hdr.hops, 0, "the reply's own path starts here");
        assert_eq!(&pad[..b"pad bytes".len()], b"pad bytes");
    }

    /// Answering is stateless: a node with no session of its own still answers,
    /// which is the ordinary case — the node being pinged is not the node
    /// pinging.
    #[test]
    fn a_node_running_no_session_still_answers() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        assert!(router.ping_session(1).is_none());

        let probe = echo_request(1, 9, 0, 0, b"");
        assert!(receive(&mut router, secs(1), 2, &probe).is_some());
    }

    /// A probe from a node we have no way to answer is dropped rather than
    /// broadcast at the mesh in hope. The pinger times it out, which is the
    /// truth: the path did not work in both directions.
    #[test]
    fn a_probe_from_an_unreachable_pinger_is_dropped() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);

        // Node 7 is known-but-unreachable by the time the probe arrives.
        learn_route(&mut router, 7, 2);
        let probe = echo_request(1, 7, 0, 0, b"");
        assert!(receive(&mut router, secs(3_600), 2, &probe).is_none());
    }

    // ---- crediting our own replies ---------------------------------------

    /// The round trip closing: a reply to our own probe is credited to the
    /// session with its RTT and both hop counts, and nothing is forwarded on.
    #[test]
    fn a_reply_to_our_probe_is_credited_to_the_session() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        let (seq, _) = router.start_ping(Duration::ZERO, mac(9), 1, secs(1), secs(5), 8);

        let mut tx = [0u8; 512];
        router.poll_ping(Duration::ZERO, &mut tx).expect("a probe");

        let reply = BatmanEchoPacket {
            packet_type: BatmanPacketType::EchoReply.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
            orig: mac(9),
            seqno: 0u16.to_be(),
            req_hops: 2,
            hops: 3,
        };
        assert!(
            receive(&mut router, Duration::from_millis(40), 2, reply.as_bytes()).is_none(),
            "a reply for us terminates here"
        );

        let s = router.ping_session(seq).expect("session");
        assert_eq!(s.received(), 1);
        assert_eq!(s.rtt_avg_us(), Some(40_000));
        let probe = s.probes().next().expect("row");
        assert_eq!(probe.state, ProbeState::Replied);
        assert_eq!(probe.fwd_hops, 2);
        assert_eq!(probe.rev_hops, 3);
        assert!(!s.active(), "the one probe asked for has been answered");
    }

    /// Polling also ages out probes whose answer never came, so a client sees
    /// loss without having to send anything more.
    #[test]
    fn polling_expires_probes_whose_answer_never_came() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        let (seq, _) = router.start_ping(Duration::ZERO, mac(9), 1, secs(1), secs(5), 8);

        let mut tx = [0u8; 512];
        router.poll_ping(Duration::ZERO, &mut tx).expect("a probe");
        assert!(router.poll_ping(secs(6), &mut tx).is_none());

        let s = router.ping_session(seq).expect("session");
        assert_eq!(s.lost(), 1);
        assert!(!s.active());
    }

    /// A reply for a session that has since been displaced is dropped rather
    /// than credited to whatever session took its place.
    #[test]
    fn a_reply_for_a_displaced_session_is_dropped() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        learn_route(&mut router, 8, 2);
        let _ = router.start_ping(Duration::ZERO, mac(9), 1, secs(1), secs(5), 8);
        let mut tx = [0u8; 512];
        router.poll_ping(Duration::ZERO, &mut tx).expect("a probe");

        // A new session, pinging somebody else, replaces the first.
        let (second, _) = router.start_ping(Duration::ZERO, mac(8), 1, secs(1), secs(5), 8);
        router.poll_ping(Duration::ZERO, &mut tx).expect("a probe");

        let stale = BatmanEchoPacket {
            packet_type: BatmanPacketType::EchoReply.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
            orig: mac(9),
            seqno: 0u16.to_be(),
            req_hops: 1,
            hops: 1,
        };
        receive(&mut router, secs(1), 2, stale.as_bytes());

        let s = router.ping_session(second).expect("session");
        assert_eq!(s.received(), 0, "another target's reply is not ours");
    }

    /// A restarted ping against the *same* target must not credit the previous
    /// session's in-flight replies to the new one.
    ///
    /// The bug this pins: probe sequence numbers used to restart at zero per
    /// session, and a reply carries only `(orig, seqno)` — nothing naming the
    /// session that sent it. Ping a slow host, restart before its replies land,
    /// and old seqno 0 would be credited to new seqno 0, stamping a round trip
    /// measured from the *new* probe's send time onto an exchange that
    /// answered the old one. The counters still balanced, which is what made it
    /// quiet: only the timing an operator reads was wrong.
    #[test]
    fn a_stale_reply_is_not_credited_to_a_restarted_session() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);

        let mut tx = [0u8; 512];
        let _ = router.start_ping(Duration::ZERO, mac(9), 3, secs(1), secs(30), 0);
        let first = router.poll_ping(Duration::ZERO, &mut tx).expect("a probe");
        let (hdr, _) = BatmanEchoPacket::ref_from_prefix(first.payload).unwrap();
        let stale_seqno = u16::from_be(hdr.seqno);

        // Restart against the same target while the first session's probe is
        // still outstanding — the operator pressing `p` twice.
        let (second, _) = router.start_ping(secs(1), mac(9), 3, secs(1), secs(30), 0);
        let mut tx = [0u8; 512];
        let fresh = router.poll_ping(secs(1), &mut tx).expect("a probe");
        let (hdr, _) = BatmanEchoPacket::ref_from_prefix(fresh.payload).unwrap();
        assert_ne!(
            u16::from_be(hdr.seqno),
            stale_seqno,
            "a new session must not reuse a sequence number that may still be in flight"
        );

        // The old session's reply arrives late.
        let reply = BatmanEchoPacket {
            packet_type: BatmanPacketType::EchoReply.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest: mac(1),
            orig: mac(9),
            seqno: stale_seqno.to_be(),
            req_hops: 9,
            hops: 9,
        };
        receive(&mut router, secs(2), 2, reply.as_bytes());

        let s = router.ping_session(second).expect("session");
        assert_eq!(
            s.received(),
            0,
            "the displaced session's reply is not this session's"
        );
    }

    /// Cancelling stops the node emitting and leaves nothing for a driver to
    /// wake on — the same convergence property the auth-lock case needs, by a
    /// different route.
    #[test]
    fn a_cancelled_session_stops_the_node_emitting() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        let (seq, _) = router.start_ping(Duration::ZERO, mac(9), 5, secs(1), secs(30), 0);

        let mut tx = [0u8; 512];
        assert!(router.poll_ping(Duration::ZERO, &mut tx).is_some());

        let session = router.cancel_ping(seq).expect("our own session cancels");
        assert!(!session.active());
        assert_eq!(session.sent(), 1, "only what actually went out");

        assert!(
            router.poll_ping(secs(10), &mut tx).is_none(),
            "no further probe is emitted"
        );
        assert_eq!(
            router.next_ping_after(secs(10)),
            None,
            "and no deadline is left behind"
        );
    }

    /// A cancelled session stays readable, so the client that stopped it can
    /// render the summary of what it did measure.
    #[test]
    fn a_cancelled_session_is_still_readable() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        let (seq, _) = router.start_ping(Duration::ZERO, mac(9), 5, secs(1), secs(30), 0);
        router.cancel_ping(seq);

        assert!(
            router.ping_session(seq).is_some(),
            "the handle still resolves — the operator has a summary to read"
        );
    }

    /// A handle that is not ours cancels nothing. Without this guard, a client
    /// polling a session that had already been displaced would stop somebody
    /// else's run on its way out.
    #[test]
    fn cancelling_needs_the_handle_that_started_the_session() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        let (seq, _) = router.start_ping(Duration::ZERO, mac(9), 5, secs(1), secs(30), 0);

        assert!(
            router.cancel_ping(seq.wrapping_add(1)).is_none(),
            "a foreign handle cancels nothing"
        );
        assert!(
            router.ping_session(seq).expect("session").active(),
            "and leaves the real session running"
        );
    }

    /// Cancelling when there is nothing to cancel is success, not an error: it
    /// is what a client does while leaving, and a session that has already
    /// stopped is the outcome it wanted.
    #[test]
    fn cancelling_nothing_is_not_an_error() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        assert!(router.cancel_ping(1).is_none());
    }

    // ---- gating -----------------------------------------------------------

    /// Probes ride the data gate. A link an operator has told to carry no data
    /// must not carry a probe either — a probe exists to prove the data path,
    /// so on a link that has none it proves nothing and costs airtime.
    #[test]
    fn probes_ride_the_data_gate() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        router.set_link_features(
            0,
            crate::features::LinkFeatures {
                tx_data: false,
                ..Default::default()
            },
        );
        assert!(!router.features_may_tx(0, Some(BatmanPacketType::EchoRequest)));
        assert!(!router.features_may_tx(0, Some(BatmanPacketType::EchoReply)));
    }

    /// And they are gated on the way *in* as well. Gating one direction only
    /// would be worse than gating neither: the node would answer probes on a
    /// link it will not carry data over, reporting a path that does not exist.
    #[test]
    fn a_probe_arriving_on_an_rx_data_off_link_is_dropped() {
        let mut router: CentralRouter = CentralRouter::new(mac(1));
        learn_route(&mut router, 9, 2);
        router.set_link_features(
            0,
            crate::features::LinkFeatures {
                rx_data: false,
                ..Default::default()
            },
        );

        let probe = echo_request(1, 9, 0, 0, b"");
        assert!(
            receive(&mut router, secs(1), 2, &probe).is_none(),
            "a link that carries no data must not answer probes on it"
        );
    }
}

#[cfg(test)]
mod mesh_renewal {
    //! Certificate renewal over the mesh, at the router layer (design 24): a
    //! board emits a `RenewReq` toward the authority its enrollment recorded,
    //! the authority's router verifies the body and surfaces the identity for
    //! its driver to hand to the certificate authority, and the `RenewReply`
    //! that comes back terminates in the board's own auth state.

    use super::*;
    // Borrowed from the sibling module rather than copied: these three build a
    // link frame and a signed OGM the same way for every router-level test in
    // this file, and three exact duplicates is how two test modules end up
    // disagreeing about what a well-formed fixture looks like.
    use super::cert_responder::link_frame_bytes;
    use super::cert_responder::mac;
    use super::cert_responder::signed_ogm;
    use batman::wire::BatmanRenewReplyPacket;
    use batman::wire::BatmanRenewReqPacket;
    use interfaces::frame::LinkFrame;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Clocked;
    use wayfinder_auth::Keypair;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn secs(n: u64) -> core::time::Duration {
        core::time::Duration::from_secs(n)
    }

    /// Auth state for the node seeded `n`, certified to `valid_to`.
    fn auth_for(authority: &Authority, n: u8, valid_to: u64) -> auth::OgmAuth {
        let kp = Keypair::from_seed(&[n; 32]);
        let cert = authority.issue_cert(mac(n), kp.ed_pubkey(), kp.x_pubkey(), 0, valid_to);
        let mut a = auth::OgmAuth::new(kp, cert, authority.trust_anchor());
        a.set_time(secs(100), Clocked::At(100));
        auth::testutil::with_session(&mut a, n);
        a
    }

    /// A router for the node seeded `n`, holding its credential.
    fn router_for(authority: &Authority, n: u8, valid_to: u64) -> CentralRouter {
        let mut router: CentralRouter = CentralRouter::new(mac(n));
        router.set_auth(auth_for(authority, n, valid_to));
        router
    }

    /// A board, in its renewal window, that has learned a route to the
    /// authority it renews against from that authority's own OGM.
    fn board_with_route_to_ca(authority: &Authority, ca_auth: &mut auth::OgmAuth) -> CentralRouter {
        // A window of [0, 1000] puts `renew_from` at 750.
        let mut board = router_for(authority, 1, 1000);
        board.set_auth_time(secs(100), Clocked::At(800));
        board
            .auth_mut()
            .unwrap()
            .set_renewal_authority(Some(&Keypair::from_seed(&[3; 32]).ed_pubkey()));

        let ogm = signed_ogm(ca_auth, mac(3), 1, 50);
        let bytes = link_frame_bytes(3, 0xff, &ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1024];
        board.handle_frame(secs(100), 0, frame, &mut tx, &mut ());
        assert_eq!(
            board.originator_table().count(),
            1,
            "the authority must be reachable before renewal can be attempted"
        );
        // A renewal request is a directed frame and so needs a *proven* next
        // hop, for the same reason a reachability probe does: the frame it
        // becomes must carry a pairwise tag, and a hop this node has not proven
        // is one it could not authenticate to anyway. Recorded directly rather
        // than driven through a challenge round, which is a different subsystem
        // and covered by its own tests.
        board.batman.note_proven(secs(100), mac(3), 0);
        board
    }

    /// A board inside its renewal window, holding a route to its authority,
    /// emits a `RenewReq` addressed toward it.
    #[test]
    fn a_board_polls_a_renewal_toward_its_recorded_authority() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca_auth = auth_for(&authority, 3, 100_000);
        let mut board = board_with_route_to_ca(&authority, &mut ca_auth);

        let mut tx = [0u8; 1024];
        let frame = board
            .poll_renewal(secs(100), &mut tx)
            .expect("due, with an authority recorded and a route to it");

        assert_eq!(
            frame.dst,
            mac(3),
            "addressed toward the next hop for the CA"
        );
        assert_eq!(frame.protocol, ETH_P_BATMAN);
        let (hdr, _) = BatmanRenewReqPacket::ref_from_prefix(frame.payload).unwrap();
        assert_eq!(hdr.packet_type, BatmanPacketType::RenewReq.as_u8());
        assert_eq!(hdr.dest, mac(3));
        assert_eq!(board.renewal_requests_sent(), 1);
    }

    /// A board with no route to its authority stays quiet and retries on the
    /// next poll — the ordinary case on a partitioned mesh (design 24 §5.4).
    #[test]
    fn a_board_with_no_route_to_its_authority_emits_nothing() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut board = router_for(&authority, 1, 1000);
        board.set_auth_time(secs(100), Clocked::At(800));
        board
            .auth_mut()
            .unwrap()
            .set_renewal_authority(Some(&Keypair::from_seed(&[3; 32]).ed_pubkey()));

        let mut tx = [0u8; 1024];
        assert!(board.poll_renewal(secs(100), &mut tx).is_none());
        assert_eq!(board.renewal_requests_sent(), 0);
    }

    /// The poll is paced. It runs from the driver's periodic arm, and a board
    /// that asked on every wake would spend a duty-cycled radio's airtime on a
    /// question whose answer changes once a week.
    ///
    /// It must advance its own deadline **whatever it decides**, including on
    /// the paths that emit nothing: a shell that sleeps on
    /// `next_renewal_after` would otherwise wake on a deadline it can never
    /// discharge and spin.
    #[test]
    fn the_renewal_poll_is_paced_however_it_ends() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca_auth = auth_for(&authority, 3, 100_000);
        let mut board = board_with_route_to_ca(&authority, &mut ca_auth);
        let mut tx = [0u8; 1024];

        assert!(board.poll_renewal(secs(100), &mut tx).is_some());
        assert!(
            board.poll_renewal(secs(100), &mut tx).is_none(),
            "a second poll on the same turn asks nothing"
        );
        // Re-primed at the later instant: a route learned fifteen minutes ago
        // has aged out, and this test is about the pacing rather than about
        // path staleness.
        let later = secs(100) + RENEWAL_POLL_INTERVAL;
        let ogm = signed_ogm(&mut ca_auth, mac(3), 2, 50);
        let bytes = link_frame_bytes(3, 0xff, &ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut ogm_tx = [0u8; 1024];
        board.handle_frame(later, 0, frame, &mut ogm_tx, &mut ());
        board.batman.note_proven(later, mac(3), 0);
        assert!(
            board.poll_renewal(later, &mut tx).is_some(),
            "and the interval does elapse"
        );

        // A poll that emits nothing still spends the interval.
        let mut quiet = router_for(&authority, 1, 1000);
        quiet.set_auth_time(secs(100), Clocked::At(100));
        quiet
            .auth_mut()
            .unwrap()
            .set_renewal_authority(Some(&Keypair::from_seed(&[3; 32]).ed_pubkey()));
        assert!(quiet.poll_renewal(secs(100), &mut tx).is_none());
        assert_eq!(
            quiet.next_renewal_after(secs(100)),
            Some(RENEWAL_POLL_INTERVAL),
            "the deadline moved even though nothing went out"
        );
    }

    /// A node with no recorded authority has no renewal deadline at all, so a
    /// shell folding this into its sleep is not woken for it.
    #[test]
    fn a_node_with_no_recorded_authority_has_no_renewal_deadline() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut board = router_for(&authority, 1, 1000);
        assert_eq!(board.next_renewal_after(secs(100)), None);

        board
            .auth_mut()
            .unwrap()
            .set_renewal_authority(Some(&Keypair::from_seed(&[3; 32]).ed_pubkey()));
        assert!(board.next_renewal_after(secs(100)).is_some());
    }

    /// **A board inside its renewal window and not yet renewed raises an
    /// alarm** (design 24 §7), and the alarm is retired the moment it is.
    ///
    /// This is the operator-facing half, and the thing that turns a silent
    /// weekly drop-off into a visible one. It is raised on every poll and
    /// coalesces on `(kind, subject)`, which is exactly the shape for a
    /// condition that persists and retries — a board asking every fifteen
    /// minutes for two days must produce one row with a count, not two hundred
    /// rows.
    ///
    /// Raised whether or not this node can act on it, because the two cases
    /// say different things and an operator reading "renewal due" beside a node
    /// that renews itself has no way to tell them apart.
    #[test]
    fn a_board_inside_its_renewal_window_raises_an_alarm() {
        use wayfinder_alarm::AlarmKind;

        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca_auth = auth_for(&authority, 3, 100_000);
        let mut board = board_with_route_to_ca(&authority, &mut ca_auth);
        let mut tx = [0u8; 1024];

        let board_alarms = alloc::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board_alarms, || {
            board.poll_renewal(secs(100), &mut tx);
        });
        let raised = board_alarms.snapshot();
        assert_eq!(raised.alarms.len(), 1, "one row, not one per attempt");
        assert_eq!(raised.alarms[0].kind, AlarmKind::CertExpiring);

        // A second attempt coalesces into the same row rather than adding one.
        let later = secs(100) + RENEWAL_POLL_INTERVAL;
        wayfinder_alarm::with_board(&board_alarms, || {
            board.poll_renewal(later, &mut tx);
        });
        let raised = board_alarms.snapshot();
        assert_eq!(raised.alarms.len(), 1);
        assert_eq!(raised.alarms[0].count, 2, "coalesced, and counted");

        // Renewed: the condition has lifted, so the row goes. Retired here
        // rather than at the moment the reply lands, so the one place that
        // decides the condition holds is the one that decides it has not.
        let kp = Keypair::from_seed(&[1; 32]);
        let reissued = authority.issue_cert(mac(1), kp.ed_pubkey(), kp.x_pubkey(), 0, 100_000);
        assert!(
            board
                .auth_mut()
                .unwrap()
                .ingest_renew_reply(reissued.as_bytes())
        );
        wayfinder_alarm::with_board(&board_alarms, || {
            board.poll_renewal(later + RENEWAL_POLL_INTERVAL, &mut tx);
        });
        assert!(
            board_alarms.snapshot().alarms.is_empty(),
            "a renewed node is not a node with a renewal problem"
        );
    }

    /// A node with no authority recorded raises the alarm too, and says so —
    /// it will *never* act on the condition, and an operator who cannot tell
    /// that from a node that renews itself is an operator who will wait for a
    /// renewal that is not coming.
    #[test]
    fn a_node_with_nowhere_to_renew_says_so_in_its_alarm() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut board = router_for(&authority, 1, 1000);
        board.set_auth_time(secs(100), Clocked::At(800));
        let mut tx = [0u8; 1024];

        let board_alarms = alloc::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board_alarms, || {
            board.poll_renewal(secs(100), &mut tx);
        });

        let raised = board_alarms.snapshot();
        assert_eq!(raised.alarms.len(), 1);
        assert!(
            raised.alarms[0].detail.contains("no renewal"),
            "the row must name which of the two cases this is, got {:?}",
            raised.alarms[0].detail
        );
    }

    /// A `RenewReq` addressed to this node is verified and the identity it
    /// proved is surfaced for the driver to hand to the certificate authority
    /// — **and never reaches the host TAP** (design 24 §4.1, §4.3).
    #[test]
    fn a_renew_req_for_self_is_verified_and_surfaced_not_delivered() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca = router_for(&authority, 3, 100_000);
        let mut board_auth = auth_for(&authority, 1, 1000);
        board_auth.set_renewal_authority(Some(&Keypair::from_seed(&[3; 32]).ed_pubkey()));

        let mut body = [0u8; 512];
        let body_len = board_auth.build_renewal_request(&mut body).unwrap();

        let hdr_len = core::mem::size_of::<BatmanRenewReqPacket>();
        let mut payload = Vec::new();
        payload.extend_from_slice(
            BatmanRenewReqPacket {
                packet_type: BatmanPacketType::RenewReq.as_u8(),
                version: BATMAN_VERSION,
                ttl: 50,
                dest: mac(3),
            }
            .as_bytes(),
        );
        payload.extend_from_slice(&body[..body_len]);
        assert_eq!(payload.len(), hdr_len + body_len);

        let bytes = link_frame_bytes(1, 3, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1024];
        let outcome = ca.handle_frame(secs(100), 0, frame, &mut tx, &mut ());

        assert!(
            outcome.deliver_local.is_none(),
            "credential-control traffic must never reach the host device"
        );
        assert!(
            outcome.forward.is_none(),
            "the answer is the authority's, and the authority is off this loop"
        );

        let verified = ca
            .take_renewal_request()
            .expect("the verified requester is surfaced for the driver");
        assert_eq!(verified.mac, mac(1));
        assert_eq!(verified.ed_pubkey, Keypair::from_seed(&[1; 32]).ed_pubkey());
        assert!(
            ca.take_renewal_request().is_none(),
            "taken once: the driver owns it from here"
        );
    }

    /// A `RenewReq` whose body does not verify surfaces nothing at all. The
    /// driver must never be handed an identity the router did not prove.
    #[test]
    fn a_renew_req_that_fails_verification_surfaces_nothing() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca = router_for(&authority, 3, 100_000);

        let mut payload = Vec::new();
        payload.extend_from_slice(
            BatmanRenewReqPacket {
                packet_type: BatmanPacketType::RenewReq.as_u8(),
                version: BATMAN_VERSION,
                ttl: 50,
                dest: mac(3),
            }
            .as_bytes(),
        );
        payload.extend_from_slice(&[0xab; 200]);

        let bytes = link_frame_bytes(1, 3, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1024];
        ca.handle_frame(secs(100), 0, frame, &mut tx, &mut ());
        assert!(ca.take_renewal_request().is_none());
    }

    /// The authority's answer: a `RenewReply` carrying the re-issued
    /// certificate, addressed back toward the requester.
    #[test]
    fn an_authority_answers_with_a_reply_addressed_back_to_the_requester() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca = router_for(&authority, 3, 100_000);
        let mut board_auth = auth_for(&authority, 1, 1000);

        // A route back to the board, learned from its own OGM.
        let ogm = signed_ogm(&mut board_auth, mac(1), 1, 50);
        let bytes = link_frame_bytes(1, 0xff, &ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1024];
        ca.handle_frame(secs(100), 0, frame, &mut tx, &mut ());
        ca.batman.note_proven(secs(100), mac(1), 0);

        let kp = Keypair::from_seed(&[1; 32]);
        let reissued = authority.issue_cert(mac(1), kp.ed_pubkey(), kp.x_pubkey(), 0, 5000);

        let mut tx = [0u8; 1024];
        let out = ca
            .send_renew_reply(secs(100), mac(1), &reissued, &mut tx)
            .expect("a route to the requester exists");
        assert_eq!(out.dst, mac(1));
        let (hdr, body) = BatmanRenewReplyPacket::ref_from_prefix(out.payload).unwrap();
        assert_eq!(hdr.packet_type, BatmanPacketType::RenewReply.as_u8());
        assert_eq!(hdr.dest, mac(1));
        assert_eq!(body, reissued.as_bytes());
    }

    /// An authority with no route back to the requester sends nothing. The
    /// requester's own retry is the backstop, so there is nothing to park.
    #[test]
    fn an_authority_with_no_route_to_the_requester_sends_nothing() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca = router_for(&authority, 3, 100_000);
        let kp = Keypair::from_seed(&[1; 32]);
        let reissued = authority.issue_cert(mac(1), kp.ed_pubkey(), kp.x_pubkey(), 0, 5000);

        let mut tx = [0u8; 1024];
        assert!(
            ca.send_renew_reply(secs(100), mac(1), &reissued, &mut tx)
                .is_none()
        );
    }

    /// The reply terminates in the board's own auth state — never on the host
    /// device — and the certificate it installed is surfaced once, for the
    /// shell to make durable.
    #[test]
    fn a_renew_reply_for_self_installs_and_is_surfaced_for_persistence() {
        let authority = Authority::from_seed(&[9; 32], 0xABCD);
        let mut ca_auth = auth_for(&authority, 3, 100_000);
        let mut board = board_with_route_to_ca(&authority, &mut ca_auth);

        let mut tx = [0u8; 1024];
        board
            .poll_renewal(secs(100), &mut tx)
            .expect("the request that this reply answers");

        let kp = Keypair::from_seed(&[1; 32]);
        let reissued = authority.issue_cert(mac(1), kp.ed_pubkey(), kp.x_pubkey(), 0, 5000);
        let mut payload = Vec::new();
        payload.extend_from_slice(
            BatmanRenewReplyPacket {
                packet_type: BatmanPacketType::RenewReply.as_u8(),
                version: BATMAN_VERSION,
                ttl: 50,
                dest: mac(1),
            }
            .as_bytes(),
        );
        payload.extend_from_slice(reissued.as_bytes());

        let bytes = link_frame_bytes(3, 1, &payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1024];
        let outcome = board.handle_frame(secs(100), 0, frame, &mut tx, &mut ());

        assert!(outcome.deliver_local.is_none());
        assert!(outcome.forward.is_none());
        assert_eq!(board.renewal_replies_accepted(), 1);
        assert_eq!(
            board.auth().unwrap().own_cert().not_after.get(),
            5000,
            "the node runs under the renewed credential from here"
        );
        let persisted = board
            .take_renewed_cert()
            .expect("the shell is handed the certificate to make durable");
        assert_eq!(persisted.not_after.get(), 5000);
        assert!(
            board.take_renewed_cert().is_none(),
            "surfaced once, so a shell cannot persist the same install twice"
        );
    }
}

#[cfg(test)]
mod cold_drop_trace {
    //! A field-free drop goes through one cold `trace_drop` callsite for the
    //! module, with the reason as a field (design 37 §5.2 and §5.3, accepted
    //! under §8.1). Each distinct `trace!` callsite costs a board image its
    //! own record-building code, so fourteen field-free drop lines cost
    //! kilobytes of flash where one costs a few hundred bytes.
    //!
    //! The record must still come from the `wayfinder` target, so that a
    //! `wayfinder=trace` filter keeps selecting it, and must still say why the
    //! frame was dropped.
    use super::*;
    use crate::features::LinkFeatures;
    use core::time::Duration;
    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use tracing_test::traced_test;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// Build the raw bytes of a BATMAN link frame `[dst][src][protocol][payload]`.
    fn link_frame(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(dst.as_bytes());
        v.extend_from_slice(src.as_bytes());
        v.extend_from_slice(&DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn rx(node: &mut CentralRouter, dst: Mac, src: Mac, payload: &[u8]) {
        let bytes = link_frame(dst, src, payload);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        let mut tx = [0u8; 1500];
        // An `rx_ogm`-off link may still answer with an echo (design 30
        // §3.3), so only local delivery is asserted absent.
        let outcome = node.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        assert!(outcome.deliver_local.is_none());
    }

    fn ogm_from(n: u8) -> Vec<u8> {
        let mut peer = CentralRouter::new(mac(n));
        let mut tx = [0u8; 1500];
        peer.poll(Duration::ZERO, 0, &mut tx)
            .expect("an open node emits an OGM")
            .payload
            .to_vec()
    }

    /// `logs_contain` exists only inside a `#[traced_test]` body, hence a macro.
    macro_rules! assert_dropped_through_helper {
        ($reason:expr) => {
            assert!(
                logs_contain(&format!("wayfinder: drop reason=\"{}\"", $reason)),
                "no `drop` record with reason {:?}",
                $reason
            )
        };
    }

    /// Every originator a locked node suppresses, and every receive it
    /// refuses, says so through the one helper.
    #[test]
    #[traced_test]
    fn auth_locked_drops_go_through_one_callsite() {
        let mut node = CentralRouter::new(mac(2));
        node.set_require_auth(true);
        assert!(node.auth_locked());

        rx(&mut node, Mac::BROADCAST, mac(1), &ogm_from(1));
        let mut tx = [0u8; 1500];
        assert!(node.poll(Duration::ZERO, 0, &mut tx).is_none());
        assert!(node.poll_keepalive(&mut tx).is_none());
        assert!(node.poll_challenge(Duration::ZERO, &mut tx).is_none());
        assert!(matches!(
            node.handle_local(Duration::ZERO, mac(9), b"payload", &mut tx),
            Err(LocalSendError::AuthLocked)
        ));
        assert!(matches!(
            node.handle_local_mcast(
                Duration::ZERO,
                &[mac(9)],
                b"payload",
                &mut tx,
                &mut super::mcast_forwarding::Collect::default()
            ),
            Err(LocalSendError::AuthLocked)
        ));

        for reason in [
            "auth locked (no membership cert)",
            "auth locked, suppressing OGM emission",
            "auth locked, suppressing keep-alive emission",
            "auth locked, suppressing challenge emission",
            "auth locked, suppressing local egress",
            "auth locked, suppressing local multicast egress",
        ] {
            assert_dropped_through_helper!(reason);
        }
        assert!(!logs_contain("drop: auth locked"));
    }

    /// The receive gates and a short transmit buffer use the helper too.
    #[test]
    #[traced_test]
    fn receive_gate_drops_go_through_one_callsite() {
        let mut node = CentralRouter::new(mac(2));
        // A unicast whose link `dst` is another hop: overheard, not received.
        rx(
            &mut node,
            mac(9),
            mac(1),
            &[
                BatmanPacketType::Unicast as u8,
                batman::wire::BATMAN_VERSION,
            ],
        );
        // An OGM on a link that does not take OGMs.
        node.set_link_features(
            0,
            LinkFeatures {
                rx_ogm: false,
                ..LinkFeatures::default()
            },
        );
        rx(&mut node, Mac::BROADCAST, mac(1), &ogm_from(1));
        // No room for even a keep-alive header.
        assert!(node.poll_keepalive(&mut [0u8; 1]).is_none());

        for reason in [
            "unicast addressed to another hop",
            "rx_ogm disabled on this link",
            "tx buffer too small for keepalive header",
        ] {
            assert_dropped_through_helper!(reason);
        }
        assert!(!logs_contain("drop: "));
    }
}

#[cfg(test)]
mod nonce_session {
    //! Where the node's nonce session lives and how it moves (design 51 §4.3).
    //!
    //! The session is the node's, not a credential's: it is seeded once at
    //! boot, rides inside whichever `OgmAuth` is installed, and comes back to
    //! the router while none is. Each test here is one of the moves, checked
    //! for the two properties the design rests on: the counter never goes
    //! back, and the session is in exactly one place.

    use super::*;
    use crate::auth::testutil::admit_each_other;
    use crate::auth::testutil::mac;
    use crate::auth::testutil::unseeded_member;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Keypair;
    use wayfinder_auth::SessionEntropy;

    fn entropy(byte: u8) -> SessionEntropy {
        SessionEntropy::from_random_bytes([byte; 32])
    }

    /// Auth state for the node seeded `n`, at the same clock every fixture
    /// here uses.
    fn auth_for(authority: &Authority, n: u8) -> auth::OgmAuth {
        unseeded_member(authority, n, mac(n), 100_000)
    }

    /// Issue `count` challenges from `router` (the node `mac(2)`) to a peer it
    /// has just admitted, returning the last nonce's session counter.
    fn challenge_n(router: &mut CentralRouter, peer: &mut auth::OgmAuth, count: usize) -> u64 {
        let own = router.auth_mut().expect("enrolled");
        admit_each_other(own, mac(2), peer, mac(3));
        for _ in 0..count {
            own.issue_challenge(mac(3)).expect("a live neighbour");
        }
        own.session_state().expect("seeded").1
    }

    /// Test 9: a shell may seed before or after restoring a credential, and
    /// the node ends up in the same state either way.
    #[test]
    fn seeding_before_or_after_set_auth_gives_the_same_session() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);

        let mut before = CentralRouter::new(mac(2));
        before.seed_session(entropy(0x11));
        before.set_auth(auth_for(&authority, 2));

        let mut after = CentralRouter::new(mac(2));
        after.set_auth(auth_for(&authority, 2));
        after.seed_session(entropy(0x11));

        let state = before.auth().and_then(auth::OgmAuth::session_state);
        assert!(state.is_some(), "the session reached the installed auth");
        assert_eq!(state, after.auth().and_then(auth::OgmAuth::session_state));
        before.assert_session_invariant();
        after.assert_session_invariant();
    }

    /// Test 5: a second seed is ignored, whether the first is held by the
    /// router or by the installed auth state, so nothing can restart the
    /// counter under a new key mid-session.
    #[test]
    fn a_second_seed_is_ignored() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut peer = auth_for(&authority, 3);

        let mut router = CentralRouter::new(mac(2));
        router.seed_session(entropy(0x11));
        router.seed_session(entropy(0x22));
        router.set_auth(auth_for(&authority, 2));
        let mut reference = CentralRouter::new(mac(2));
        reference.seed_session(entropy(0x11));
        reference.set_auth(auth_for(&authority, 2));
        assert_eq!(
            router.auth().and_then(auth::OgmAuth::session_state),
            reference.auth().and_then(auth::OgmAuth::session_state),
            "a second seed before set_auth replaced the first"
        );

        let counter = challenge_n(&mut router, &mut peer, 3);
        let held = router.auth().and_then(auth::OgmAuth::session_state);
        router.seed_session(entropy(0x33));
        assert_eq!(
            router.auth().and_then(auth::OgmAuth::session_state),
            held,
            "a seed with a session installed changed the key or the counter"
        );
        assert_eq!(held.map(|s| s.1), Some(counter));
        router.assert_session_invariant();
    }

    /// Test 2: a reinstall through `set_auth` for the same identity carries
    /// the counter on, so no nonce repeats across it.
    #[test]
    fn a_reinstall_never_repeats_a_nonce() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut peer = auth_for(&authority, 3);
        let mut router = CentralRouter::new(mac(2));
        router.seed_session(entropy(0x11));

        let mut nonces = [[0u8; auth::CHALLENGE_NONCE_LEN]; 1000];
        for half in nonces.chunks_mut(500) {
            router.set_auth(auth_for(&authority, 2));
            let own = router.auth_mut().expect("enrolled");
            admit_each_other(own, mac(2), &mut peer, mac(3));
            for n in half.iter_mut() {
                *n = own.issue_challenge(mac(3)).expect("a live neighbour");
            }
        }
        assert_eq!(
            router
                .auth()
                .and_then(auth::OgmAuth::session_state)
                .map(|s| s.1),
            // One more than the challenges: the draw behind the neighbour's
            // delivery row (design 36 §4.3).
            Some(1001),
            "the counter restarted at the reinstall"
        );
        nonces.sort_unstable();
        assert!(
            nonces.windows(2).all(|w| w[0] != w[1]),
            "a nonce repeated across the reinstall"
        );
    }

    /// Test 4: an unseeded node is refused a challenge but the attempt still
    /// counts, so the driver's poll loop ends and its next wake is not now.
    /// Once seeded, the neighbour is challenged when it is next due.
    #[test]
    fn an_unseeded_poll_refuses_but_still_advances_the_schedule() {
        use core::time::Duration;
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut peer = CentralRouter::new(mac(3));
        peer.set_auth(auth_for(&authority, 3));
        let mut router = CentralRouter::new(mac(2));
        router.set_auth(auth_for(&authority, 2));
        let mut tx = [0u8; 1024];
        let ogm = peer
            .poll(Duration::ZERO, 0, &mut tx)
            .expect("the first OGM is due")
            .payload
            .to_vec();
        let mut bytes = [Mac::BROADCAST.0, mac(3).0].concat();
        bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        bytes.extend_from_slice(&ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
        router.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
        let refused = |r: &CentralRouter| r.auth().map(auth::OgmAuth::challenges_refused_unseeded);

        assert!(router.poll_challenge(Duration::ZERO, &mut tx).is_none());
        assert_eq!(refused(&router), Some(1));
        let wait = router
            .next_challenge_after(Duration::ZERO)
            .expect("the neighbour is still to be proven");
        assert!(wait > Duration::ZERO, "the driver would spin");
        assert!(router.poll_challenge(Duration::ZERO, &mut tx).is_none());
        assert_eq!(refused(&router), Some(1), "not due again yet");

        router.seed_session(entropy(0x11));
        let (target, _) = router
            .poll_challenge(wait, &mut tx)
            .expect("due, and seeded");
        assert_eq!(target, mac(3));
    }

    /// Test 3: a seed rotation by `set_auth` carries the session and derives
    /// its key again from the new keypair.
    #[test]
    fn a_seed_rotation_carries_the_session_under_a_new_key() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut peer = auth_for(&authority, 3);
        let mut router = CentralRouter::new(mac(2));
        router.seed_session(entropy(0x11));
        router.set_auth(auth_for(&authority, 2));
        challenge_n(&mut router, &mut peer, 2);
        let (old_key, old_counter) = router
            .auth()
            .and_then(auth::OgmAuth::session_state)
            .expect("seeded");

        let kp = Keypair::from_seed(&[4; 32]);
        let cert = authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 0, 100_000);
        router.set_auth(auth::OgmAuth::new(kp, cert, authority.trust_anchor()));

        let (key, counter) = router
            .auth()
            .and_then(auth::OgmAuth::session_state)
            .expect("the session moved to the new auth state");
        assert_ne!(key, old_key, "the key was not derived again");
        assert_eq!(counter, old_counter, "the counter did not carry on");
        router.assert_session_invariant();
    }

    /// Test 7 and 8: a revocation hands the session back to the router, and
    /// re-enrolment takes it again with its counter intact, through both ways
    /// a node is revoked.
    #[test]
    fn a_revoked_and_re_enrolled_node_keeps_its_session() {
        for via_ingest in [true, false] {
            let authority = Authority::from_seed(&[1; 32], 0xABCD);
            let mut peer = auth_for(&authority, 3);
            // At the re-admitted certificate's clock, so the peer accepts it.
            peer.set_time(
                core::time::Duration::from_secs(700),
                wayfinder_auth::Clocked::At(700),
            );
            let mut router = CentralRouter::new(mac(2));
            router.assert_session_invariant();
            router.seed_session(entropy(0x11));
            router.assert_session_invariant();
            router.set_auth(auth_for(&authority, 2));
            router.auth_mut().expect("enrolled").set_time(
                core::time::Duration::from_secs(700),
                wayfinder_auth::Clocked::At(700),
            );
            router.assert_session_invariant();
            let last_before = challenge_n(&mut router, &mut peer, 5);

            let record = authority.revoke(mac(2), 500, 100_000);
            if via_ingest {
                router.ingest_revocation(&record, core::time::Duration::from_secs(1));
            } else {
                router.note_self_revoked(record);
            }
            assert!(router.auth().is_none(), "revoked");
            router.assert_session_invariant();

            let kp = Keypair::from_seed(&[2; 32]);
            let readmitted =
                authority.issue_cert(mac(2), kp.ed_pubkey(), kp.x_pubkey(), 600, 100_000);
            let mut auth = auth::OgmAuth::new(kp, readmitted, authority.trust_anchor());
            auth.set_time(
                core::time::Duration::from_secs(700),
                wayfinder_auth::Clocked::At(700),
            );
            router.set_auth(auth);
            router.assert_session_invariant();
            assert!(!router.auth_locked(), "re-enrolled");

            let first_after = challenge_n(&mut router, &mut peer, 1);
            assert!(
                first_after > last_before,
                "the counter went back across a revocation ({last_before} -> {first_after})"
            );
        }
    }
}
