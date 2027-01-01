//! Capacity-erased access to a [`CentralRouter`](crate::CentralRouter).
//!
//! [`CentralRouter`](crate::CentralRouter) is const-generic over thirteen table
//! capacities so one routing core serves both a Linux gateway and a
//! kilobytes-of-RAM MCU. That is right for the *type*, but it is a tax on every
//! generic function written against it: each has to re-declare all thirteen and
//! then re-apply them to the router type, which buries the arguments that
//! actually vary under thirty lines of boilerplate.
//!
//! [`RouterOps`] is that surface with the capacities erased. Code that merely
//! *drives* a router — the driver shells and their shared planning core — takes
//! `R: RouterOps` and never names a capacity. Capacity stays where it belongs:
//! at the point a node picks its profile, via
//! [`define_profile!`](crate::define_profile) and [`router_for!`](crate::router_for).
//!
//! [`RouterAuthOps`] is a **sibling** carrying the four credential verbs —
//! `poll_challenge`/`next_challenge_after`, `poll_renewal`/`next_renewal_after`.
//! Nothing on it is a routing decision: they drive exchanges that belong to
//! [`auth`](crate::auth), which builds their frames and only borrows a
//! [`Paths`](crate::auth::Paths) view to address them. See its own docs for
//! what the narrower bound buys.
//!
//! # Scope
//!
//! Deliberately the *driver* surface, not everything a `CentralRouter` can do.
//! The read-only observability accessors the management API projects
//! (`link_quality_records`, `keepalive_table`, `ogm_schedule`,
//! `interface_throughput`, the occupancy gauges, …) are **not** here:
//! `wayfinder-server`'s `RouterAdapter` already exists to project those onto
//! `WayfinderDataProvider`, and duplicating ~25 accessors here would buy one
//! generic header while creating a second near-copy of that trait to keep in
//! step. `RouterAdapter` therefore stays const-generic; see its module docs.
//!
//! # Why an associated type for auth
//!
//! [`OgmAuth`](crate::auth::OgmAuth) is *itself* const-generic over four
//! capacities, so `auth_mut` cannot hand back a concrete type without
//! reintroducing the problem. It returns [`RouterOps::Auth`] instead, bounded by
//! [`OgmAuthOps`] — which needs only the operations generic code actually
//! performs. `dyn` is not an option: [`OgmAuth::revoked_macs`] returns an
//! `impl Iterator`, and this crate is `no_std` with no allocator to box one.
//!
//! [`OgmAuth::revoked_macs`]: crate::auth::OgmAuth::revoked_macs

use batman::wire::BatmanPacketType;
use core::time::Duration;

use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameData;
use interfaces::frame::Mac;
use interfaces::link::LinkMetrics;

use crate::CentralRouter;
use crate::EgressInterface;
use crate::LocalFrame;
use crate::LocalSendError;
use crate::McastPlan;
use crate::RxOutcome;
use crate::auth::OgmAuth;
use crate::features::LinkFeatures;
use crate::link::LinkSpeed;
use crate::linksec::Mode;
use crate::linksec::Opened;
use crate::load::TxDrop;
use interfaces::engine::FrameSink;

/// The operations generic code performs on a router's opt-in authentication
/// state, with [`OgmAuth`]'s four table capacities erased.
///
/// Intentionally narrow: only what a driver needs on the send path. Anything
/// richer (cert-store inspection, revocation listing, the trust anchor) is read
/// through a concrete `OgmAuth`, which every non-generic caller already has.
pub trait OgmAuthOps {
    /// Write the pairwise authentication tag for a directed frame to `dst` into
    /// `trailer`, returning the tag length, or `None` when no pairwise key for
    /// `dst` is known (the frame must then be dropped rather than sent in the
    /// clear).
    ///
    /// `frame` is the frame body the tag covers; `trailer` is the reserved
    /// trailing bytes to write into.
    fn tag_directed(&mut self, dst: Mac, frame: &[u8], trailer: &mut [u8]) -> Option<usize>;

    /// Count one pairwise-tagged directed frame as committed to next hop
    /// `dst`: call it once the frame has at least one interface to go out on,
    /// never merely because it was tagged. See
    /// [`OgmAuth::note_directed_sent`].
    fn note_directed_sent(&mut self, dst: Mac, frame: &[u8]);

    /// Whether `trailer` is a valid pairwise tag from `src` over `frame`.
    ///
    /// `false` for a malformed trailer, an unverified or foreign neighbor, or a
    /// replayed counter — in every case the frame must be dropped rather than
    /// routed unauthenticated.
    fn verify_directed(&mut self, src: Mac, frame: &[u8], trailer: &[u8]) -> bool;

    /// Whether `trailer` is a valid pairwise tag from `src` over `frame`, for
    /// the one sub-type whose freshness comes from a challenge nonce rather
    /// than the replay counter — a next-hop proof response.
    ///
    /// Same tag check as [`verify_directed`](Self::verify_directed); it differs
    /// only in holding a counter behind our high-water pending that nonce
    /// instead of refusing it. See [`OgmAuth::verify_directed_nonce_fresh`].
    fn verify_directed_nonce_fresh(&mut self, src: Mac, frame: &[u8], trailer: &[u8]) -> bool;

    /// Sign a multicast frame one transmission carries to several next hops,
    /// writing the fan-out trailer. See [`OgmAuth::sign_fanout`].
    fn sign_fanout(&mut self, frame: &[u8], trailer: &mut [u8]) -> Option<usize>;

    /// Verify a fan-out multicast trailer from neighbour `src`.
    /// See [`OgmAuth::verify_fanout`].
    fn verify_fanout(&mut self, src: Mac, frame: &[u8], trailer: &[u8]) -> bool;

    /// This node's own trust anchor. See [`OgmAuth::anchor`].
    fn anchor(&self) -> &wayfinder_auth::TrustAnchor;

    /// The revocation records this node currently holds. See
    /// [`OgmAuth::revocations`].
    fn revocations(&self) -> impl Iterator<Item = &wayfinder_auth::RevocationRecord> + '_;
    /// A count that moves whenever [`revocations`](Self::revocations) changes.
    /// See [`OgmAuth::revocations_generation`].
    fn revocations_generation(&self) -> u32;
}

impl<
    const NEIGHBOR_KEYS: usize,
    const REVOKED: usize,
    const IN_FLIGHT_CERT_REQUESTS: usize,
    const PENDING_REPLIES: usize,
> OgmAuthOps for OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT_CERT_REQUESTS, PENDING_REPLIES>
{
    fn tag_directed(&mut self, dst: Mac, frame: &[u8], trailer: &mut [u8]) -> Option<usize> {
        OgmAuth::tag_directed(self, dst, frame, trailer)
    }

    fn note_directed_sent(&mut self, dst: Mac, frame: &[u8]) {
        OgmAuth::note_directed_sent(self, dst, frame)
    }

    fn verify_directed(&mut self, src: Mac, frame: &[u8], trailer: &[u8]) -> bool {
        OgmAuth::verify_directed(self, src, frame, trailer)
    }

    fn verify_directed_nonce_fresh(&mut self, src: Mac, frame: &[u8], trailer: &[u8]) -> bool {
        OgmAuth::verify_directed_nonce_fresh(self, src, frame, trailer)
    }

    fn sign_fanout(&mut self, frame: &[u8], trailer: &mut [u8]) -> Option<usize> {
        OgmAuth::sign_fanout(self, frame, trailer)
    }

    fn verify_fanout(&mut self, src: Mac, frame: &[u8], trailer: &[u8]) -> bool {
        OgmAuth::verify_fanout(self, src, frame, trailer)
    }

    fn anchor(&self) -> &wayfinder_auth::TrustAnchor {
        OgmAuth::anchor(self)
    }

    fn revocations(&self) -> impl Iterator<Item = &wayfinder_auth::RevocationRecord> + '_ {
        OgmAuth::revocations(self)
    }

    fn revocations_generation(&self) -> u32 {
        OgmAuth::revocations_generation(self)
    }
}

/// A mesh router, with its table capacities erased.
///
/// Implemented once for every [`CentralRouter`](crate::CentralRouter) capacity
/// profile, so a driver writes `R: RouterOps` instead of thirteen const
/// arguments. See the [module docs](self) for scope and rationale.
pub trait RouterOps {
    /// This router's authentication state type — [`OgmAuth`] at whatever
    /// capacities the profile chose.
    type Auth: OgmAuthOps;

    /// How many mesh interfaces this router tracks.
    ///
    /// The one capacity deliberately *not* erased: it is part of the contract
    /// with a driver, which must not hold more links than the router can
    /// schedule. A surplus link is never given an OGM slot
    /// (`configure_interface_ogm` no-ops past the bound), so the node would go
    /// silently mute on a link it believes is up. Exposing it as an associated
    /// const lets a driver enforce `N <= R::INTERFACES` at compile time.
    const INTERFACES: usize;

    /// Build a router for node `self_ident` at this type's capacities.
    ///
    /// On the trait rather than left to the inherent constructor so a driver
    /// generic over `R` can build its own router. Mirrors
    /// [`CentralRouter::with_capacities`].
    fn with_capacities(self_ident: Mac) -> Self;

    // ---- receive path -----------------------------------------------------

    /// Process one received link frame, folding in its physical-layer metrics,
    /// and return anything to forward onto the mesh or deliver to the local
    /// host. See [`CentralRouter::handle_frame_with_metrics`].
    fn handle_frame_with_metrics<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        metrics: LinkMetrics,
        tx_buf: &'tx mut [u8],
        out: &mut dyn FrameSink,
    ) -> RxOutcome<'rx, 'tx>;

    // ---- periodic emission ------------------------------------------------

    /// Produce this node's due periodic OGM for interface `iface_idx` into
    /// `tx_buf`, if one is due. See [`CentralRouter::poll`]. `tx_buf` must hold
    /// at least [`ogm_floor`](Self::ogm_floor) bytes.
    fn poll<'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>>;

    /// Do the upkeep [`poll`](Self::poll) does, without an OGM, for a due
    /// interface whose `tx_ogm` is off. See [`CentralRouter::poll_silently`].
    fn poll_silently(&mut self, now: Duration);

    /// The payload the engine writes for this node's own OGM before
    /// authentication adds to it: the OGM header plus a multicast TVLV naming
    /// the groups joined now (design 45 §3.4).
    ///
    /// The engine writes that much into `poll`'s buffer with no bounds check,
    /// so a driver sizing the buffer to a link's cap must not call `poll` with
    /// less. It is not what the profile has room for: the `host` profile holds
    /// 64 groups, 406 B, and a node in none of them fits a BLE frame.
    fn ogm_floor(&self) -> usize;

    /// Produce a due keep-alive into `tx_buf`, if one is due.
    fn poll_keepalive<'tx>(&mut self, tx_buf: &'tx mut [u8]) -> Option<LinkFrameData<'tx>>;

    /// How many mesh interfaces are configured.
    fn num_interfaces(&self) -> usize;

    /// This node's own mesh address — the link-layer `dst` a neighbor puts on a
    /// *directed* frame it is handing to this hop. (A flood is addressed to a
    /// group instead, which is why the caller below treats the two apart.)
    ///
    /// On the driver surface because the receive path has to tell a frame
    /// addressed to this node from one merely overheard: a fan-out copy of a
    /// next-hop challenge, or a neighbor's unicast to another neighbor on a
    /// shared medium. Both reach `handle_mesh_frame` on every shell, and
    /// answering them as though they were ours turned an honest neighbor into a
    /// permanent `UnauthenticatedTraffic` row (design 09 §8.12).
    ///
    /// Same value as [`CentralRouter::self_ident`], which this forwards to.
    fn self_ident(&self) -> Mac;

    /// Forwards to [`CentralRouter::encryption`].
    fn encryption(&self) -> Option<Mode>;

    /// Forwards to [`CentralRouter::seed_encryption`].
    fn seed_encryption(&mut self, seed: [u8; 32]);

    /// Forwards to [`CentralRouter::can_encrypt`].
    fn can_encrypt(&self) -> bool;

    /// Forwards to [`CentralRouter::set_encryption`].
    fn set_encryption(&mut self, mode: Option<Mode>);

    /// Forwards to [`CentralRouter::accepts_plain`].
    fn accepts_plain(&self, src: Mac) -> bool;

    /// Forwards to [`CentralRouter::record_encryption_refusal`].
    fn record_encryption_refusal(&mut self);

    /// Forwards to [`CentralRouter::seal_hop`].
    fn seal_hop(
        &mut self,
        iface: usize,
        max_frame: usize,
        dst: Mac,
        protocol: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Option<usize>;

    /// Forwards to [`CentralRouter::plain_copy_due`].
    fn plain_copy_due(&mut self, iface: usize, dst: Mac) -> bool;

    /// Forwards to [`CentralRouter::open_hop`].
    #[allow(clippy::too_many_arguments)]
    fn open_hop<'a>(
        &mut self,
        now: Duration,
        iface: usize,
        max_frame: usize,
        dst: Mac,
        src: Mac,
        body: &[u8],
        scratch: &'a mut [u8],
        send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Option<Opened<'a>>;

    /// Forwards to [`CentralRouter::record_rx`].
    fn record_rx(&mut self, idx: usize, bytes: usize, now: Duration);

    /// Record one directed frame dropped for want of a pairwise key with its
    /// next hop.
    fn record_untaggable_drop(&mut self, now: Duration);

    /// Record `dests` multicast destinations lost with a group the driver
    /// could not emit. See [`CentralRouter::record_mcast_group_drop`].
    fn record_mcast_group_drop(&mut self, dests: usize);

    /// Produce this node's due reachability probe into `tx_buf`, if one is due.
    ///
    /// **At most one probe per call** — deliberately unlike
    /// [`poll`](Self::poll) and [`poll_challenge`](RouterAuthOps::poll_challenge),
    /// whose
    /// callers loop until `None`. See
    /// [`CentralRouter::poll_ping`](crate::CentralRouter::poll_ping) for why a
    /// driver that slept through several intervals must not wake to a burst.
    fn poll_ping<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>>;

    /// Time from `now` until the running probe session next needs servicing, or
    /// `None` when there is no unfinished session.
    ///
    /// A shell that sleeps must fold this into the same `min` as
    /// [`next_broadcast_after`](Self::next_broadcast_after) and its siblings,
    /// for the same reason
    /// [`next_challenge_after`](RouterAuthOps::next_challenge_after)
    /// documents: a probe left riding the OGM schedule waits up to a full
    /// `i_max` on a settled mesh, by which time it has timed out.
    fn next_ping_after(&self, now: Duration) -> Option<Duration>;

    /// Make re-floods wait a random time. The caller must then service
    /// [`poll_reflood`](Self::poll_reflood). See
    /// [`CentralRouter::pace_refloods`](crate::CentralRouter::pace_refloods).
    fn pace_refloods(&mut self);

    /// Produce the next re-flood due by `now` into `tx_buf`, with the interface
    /// it leaves on. See
    /// [`CentralRouter::poll_reflood`](crate::CentralRouter::poll_reflood).
    fn poll_reflood<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<(usize, LinkFrameData<'tx>)>;

    /// Time from `now` until the next waiting re-flood is due, or `None` when
    /// none waits. A shell that sleeps must fold this into the same `min` as
    /// [`next_broadcast_after`](Self::next_broadcast_after), or a re-flood
    /// waits for whatever wakes the loop next.
    fn next_reflood_after(&self, now: Duration) -> Option<Duration>;

    /// Produce one delivery report this node owes into `tx_buf`, and judge the
    /// frames whose own report is overdue. Call until it returns `None`. See
    /// [`CentralRouter::poll_delivery`].
    fn poll_delivery<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>>;

    /// Take back tracked data that was built and then not sent.
    /// See [`CentralRouter::void_tracked`].
    fn void_tracked(&mut self, packet: &[u8]);

    /// Time from `now` until [`poll_delivery`](Self::poll_delivery) next has
    /// work, or `None` while no tracked traffic is waiting. A shell that sleeps
    /// must fold this into the same `min` as its siblings.
    fn next_delivery_after(&self, now: Duration) -> Option<Duration>;

    /// Set interface `idx`'s Trickle bounds, so a fast LAN link and a slow LoRa
    /// link back off on their own schedules.
    fn configure_interface_ogm(
        &mut self,
        idx: usize,
        i_min: Duration,
        i_max: Duration,
        now: Duration,
    );

    /// Set interface `idx`'s keep-alive interval (`None` disables it).
    fn configure_interface_keepalive(
        &mut self,
        idx: usize,
        interval: Option<Duration>,
        now: Duration,
    );

    /// The interface whose OGM is due at `now`, if any.
    fn due_interface(&self, now: Duration) -> Option<usize>;

    /// The interface whose keep-alive is due at `now`, if any.
    fn due_keepalive_interface(&self, now: Duration) -> Option<usize>;

    /// Time from `now` until the soonest periodic OGM is due.
    fn next_broadcast_after(&self, now: Duration) -> Duration;

    /// Time from `now` until the soonest keep-alive is due.
    fn next_keepalive_after(&self, now: Duration) -> Duration;

    /// Record that interface `idx` emitted its OGM at `now`, advancing Trickle.
    fn on_interface_emitted(&mut self, idx: usize, now: Duration);

    /// Record that interface `idx` emitted its keep-alive at `now`.
    fn on_keepalive_emitted(&mut self, idx: usize, now: Duration);

    // ---- egress -----------------------------------------------------------

    /// Choose the egress interface for `dest`: one interface, every interface
    /// (a flood), or `None` when no route is known.
    fn get_egress_interface(&mut self, now: Duration, dest: Mac) -> Option<EgressInterface>;

    /// Whether interface `idx` may transmit a frame of this BATMAN packet type,
    /// per its configured [`LinkFeatures`]. `None` means "not a BATMAN frame,
    /// or a sub-type this build does not recognise", which is never gated.
    /// `class` is the frame's [`classify`](Self::classify), held to the
    /// link's lowest class (design 72 §3.2).
    fn link_may_tx(
        &self,
        idx: usize,
        packet_type: Option<BatmanPacketType>,
        class: crate::class::Classified,
    ) -> bool;

    /// Record that [`link_may_tx`](Self::link_may_tx) refused a frame about to
    /// be sent on `idx`, counted if its class alone held it back (design 72
    /// §3.6).
    fn record_gated(
        &mut self,
        idx: usize,
        packet_type: Option<BatmanPacketType>,
        class: crate::class::Classified,
    );

    /// The class of an outgoing mesh packet, from its type byte on (design 72
    /// §3.1).
    fn classify(&self, packet: &[u8]) -> crate::class::Classified;

    /// This interface's participation gates.
    fn link_features(&self, idx: usize) -> LinkFeatures;

    /// Set this interface's participation gates.
    fn set_link_features(&mut self, idx: usize, features: LinkFeatures);

    /// Set how fast this interface is, from what its link declares or its
    /// config overrides. Part of the driver surface because only the driver
    /// holds the links.
    fn set_link_speed(&mut self, idx: usize, speed: LinkSpeed);

    /// Name this interface, for the management API to report it under.  Part of
    /// the driver surface because naming happens at link-wiring time, alongside
    /// the Trickle bounds and participation gates, from the same per-link
    /// config.
    fn set_interface_name(&mut self, idx: usize, name: &str);

    // ---- observability the send path feeds --------------------------------

    /// Fold `bytes` transmitted on interface `idx` into its rate estimator.
    fn record_tx(&mut self, idx: usize, bytes: usize, now: Duration);

    /// Record a frame interface `idx` did not send, returning whether that is
    /// now happening to a large share of its frames.
    fn record_tx_drop(&mut self, idx: usize, drop: TxDrop, now: Duration) -> bool;

    /// Record how many frames one pass staged and how many a full buffer
    /// refused, returning whether many recent passes now refuse something.
    fn record_staged(&mut self, accepted: usize, refused: usize) -> bool;

    /// Number of originators currently in the routing table.
    fn originator_count(&self) -> usize;

    // ---- auth -------------------------------------------------------------

    /// Install authentication state, enabling OGM signing and verification.
    fn set_auth(&mut self, auth: Self::Auth);

    /// This router's authentication state, or `None` when auth is off.
    fn auth_mut(&mut self) -> Option<&mut Self::Auth>;

    /// This router's authentication state, or `None` when auth is off.
    ///
    /// The shared-borrow sibling of [`auth_mut`](Self::auth_mut), for a driver
    /// that only needs to ask whether auth is installed (or reach a read-only
    /// verb on [`OgmAuthOps`]) without excluding a concurrent mutator.
    fn auth(&self) -> Option<&Self::Auth>;

    // ---- local host egress --------------------------------------------------

    /// Wrap host data destined for `dest` in the appropriate BATMAN packet,
    /// ready to hand to a link. See [`CentralRouter::handle_local`].
    fn handle_local<'tx>(
        &mut self,
        now: Duration,
        dest: Mac,
        payload: &[u8],
        tx_buf: &'tx mut [u8],
    ) -> Result<LocalFrame<'tx>, LocalSendError>;

    /// Wrap host data for a whole set of multicast listeners, emitting one
    /// frame per next hop into `out`. See [`CentralRouter::handle_local_mcast`].
    fn handle_local_mcast(
        &mut self,
        now: Duration,
        dests: &[Mac],
        payload: &[u8],
        tx_buf: &mut [u8],
        out: &mut dyn FrameSink,
    ) -> Result<(), LocalSendError>;

    /// Decide how to deliver a multicast frame for `group`: as individual
    /// unicasts to each known listener, or by flooding. See
    /// [`CentralRouter::mcast_plan`].
    fn mcast_plan(&self, group: Mac) -> McastPlan;

    /// The originators that have announced interest in `group` — the targets
    /// for [`McastPlan::Unicast`]. See [`CentralRouter::mcast_targets`].
    fn mcast_targets(&self, group: Mac) -> impl Iterator<Item = Mac> + '_;

    /// Set the multicast groups the local host listens to (typically from IGMP
    /// snooping). See [`CentralRouter::set_local_mcast_groups`].
    fn set_local_mcast_groups(&mut self, now: Duration, groups: &[Mac]);

    // ---- revocation and renewal ---------------------------------------------

    /// Ingest a signed revocation (the operator/management-API entry point for
    /// an emergency purge), returning whether it was newly recorded. See
    /// [`CentralRouter::ingest_revocation`].
    fn ingest_revocation(
        &mut self,
        record: &wayfinder_auth::RevocationRecord,
        now: Duration,
    ) -> bool;

    /// Give back stored revocation records, returning how many were taken.
    /// See [`CentralRouter::restore_revocations`].
    fn restore_revocations<'a>(
        &mut self,
        records: impl IntoIterator<Item = &'a wayfinder_auth::RevocationRecord>,
        now: Duration,
    ) -> usize;

    /// Take and clear the flag saying auth was installed on a router that had
    /// none. See [`CentralRouter::take_revocation_restore_needed`].
    fn take_revocation_restore_needed(&mut self) -> bool;

    /// Whether this node has a self-revocation recorded that has not yet been
    /// taken for persistence. See [`CentralRouter::self_revocation_pending`].
    fn self_revocation_pending(&self) -> bool;

    /// Take this node's own recorded self-revocation, if any, so a caller can
    /// persist it. See [`CentralRouter::take_self_revocation`].
    fn take_self_revocation(&mut self) -> Option<wayfinder_auth::RevocationRecord>;

    /// Advance both of the router's clocks and reconcile the engine's next-hop
    /// proofs against the key material behind them.
    ///
    /// On the trait rather than reached through
    /// [`auth_mut`](Self::auth_mut) for the reason `CentralRouter`'s own
    /// version documents: advancing the auth clock can evict a lapsed peer's
    /// key, and the engine's proofs were answered *with* that key, so the two
    /// have to move together or a route reports healthy while every frame over
    /// it is dropped for want of the key.
    ///
    /// `wall` is a posture, not a reading: a shell with no absolute time passes
    /// [`Clocked::Unknown`](wayfinder_auth::Clocked) and the node keeps routing
    /// while judging no validity window (design 20 §4.2).
    fn set_auth_time(&mut self, now: Duration, wall: wayfinder_auth::Clocked);
}

/// The credential work a shell drives on the router's behalf.
///
/// A **sibling of [`RouterOps`], not part of it**, and the split is the point:
/// nothing here is a routing decision. Renewing a membership certificate and
/// proving a next hop are the auth module's exchanges — `CentralRouter` only
/// lends it a view of the routing state needed to address a frame (see
/// [`auth::Paths`](crate::auth::Paths)), and every method below is a two-line
/// delegation for that reason.
///
/// **What the split actually buys, stated honestly**, because it is a caller-
/// side property and not an implementor-side one: there is exactly one
/// implementor of either trait (`CentralRouter`, blanket over every capacity
/// profile), so no *type* is partitioned. What is partitioned is the **bounds**.
/// Nine functions in `wayfinder-driver-core` take `R: RouterOps` —
/// `handle_mesh_frame`, `poll_due_ogms`, `poll_due_keepalives`,
/// `poll_due_pings`, `handle_link_result`, `plan_dispatch`, `strip_directed`,
/// `tag_directed_into`, `flush_mcast_groups` — and can now be shown, from their
/// signatures alone, not to touch credentials. Three (`poll_due_challenges`,
/// `poll_due_renewal`, `poll_due_all`) take `R: RouterAuthOps`. That is a real
/// least-privilege line and it is used today; it is worth about what one extra
/// trait costs, and no more.
///
/// The supertrait bound is load-bearing rather than decorative:
/// `poll_due_challenges` calls `num_interfaces` and `link_may_tx` alongside
/// `poll_challenge`, so an independent trait would only spell `R: RouterOps +
/// RouterAuthOps` at three signatures and buy nothing.
///
/// Implemented once, blanket, for every [`CentralRouter`] capacity profile,
/// exactly like `RouterOps`.
pub trait RouterAuthOps: RouterOps {
    /// Produce a next-hop proof challenge for one neighbor awaiting one, with
    /// the neighbor it is addressed to. `None` when none is due.
    ///
    /// **Implementations must mark the selected candidate as challenged before
    /// anything can fail**, including on the paths that then return `None`.
    /// Callers loop until `None` ([`poll_due_challenges`]), so a candidate left
    /// unmarked is re-selected forever and the driver's event loop hangs.
    ///
    /// [`poll_due_challenges`]: ../../wayfinder_driver_core/fn.poll_due_challenges.html
    fn poll_challenge<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<(Mac, LinkFrameData<'tx>)>;

    /// Whether the challenge [`poll_challenge`](Self::poll_challenge) just
    /// produced for `neighbor` is to be sent on interface `idx`: the fastest
    /// links first, every link once one has gone unanswered. Includes the
    /// link's transmit gate.
    fn challenge_covers(&self, neighbor: Mac, idx: usize) -> bool;

    /// Time from `now` until the soonest next-hop proof challenge is due, or
    /// `None` when there is nothing to challenge.
    ///
    /// A shell that sleeps must fold this into the same `min` as
    /// [`next_broadcast_after`](RouterOps::next_broadcast_after) and
    /// [`next_keepalive_after`](RouterOps::next_keepalive_after). Proof is not
    /// on the OGM schedule and must not be left to ride it: a newly discovered
    /// originator would then wait for the next Trickle deadline before it was
    /// challenged, which on a settled mesh is a full `i_max` during which it
    /// can carry no traffic. A shell whose caller drives its own clock
    /// (`wayfinder-tick-driver`) has no sleep to shorten and can ignore this.
    fn next_challenge_after(&self, now: Duration) -> Option<Duration>;

    /// Emit this node's due membership-certificate renewal request into
    /// `tx_buf`, if one is due and there is a path to the authority.
    ///
    /// **At most one per call**, like [`poll_ping`](RouterOps::poll_ping) and
    /// unlike [`poll`](RouterOps::poll): a shell that slept through several
    /// intervals must not wake and put three copies of the same question on a
    /// duty-cycled radio.
    ///
    /// See [`OgmAuth::poll_renewal`] for what "due" means on a node whose clock
    /// is a lower bound, and for why the deadline advances even on the paths
    /// that emit nothing.
    fn poll_renewal<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>>;

    /// Time from `now` until this node next evaluates whether to renew, or
    /// `None` when it has nowhere to ask.
    ///
    /// The deadline half of [`poll_renewal`](Self::poll_renewal), and a shell
    /// that sleeps must fold it into the same `min` as its OGM and keep-alive
    /// deadlines — only a shell that can make the answer *durable* should be
    /// driving either, which is why `poll_due_all` leaves both out.
    fn next_renewal_after(&self, now: Duration) -> Option<Duration>;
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
> RouterOps
    for CentralRouter<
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
    type Auth = OgmAuth<NEIGHBOR_KEYS, REVOKED, IN_FLIGHT_CERT_REQUESTS, PENDING_REPLIES>;

    const INTERFACES: usize = INTERFACES;

    fn with_capacities(self_ident: Mac) -> Self {
        Self::with_capacities(self_ident)
    }

    fn handle_frame_with_metrics<'rx, 'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        frame: &'rx LinkFrame,
        metrics: LinkMetrics,
        tx_buf: &'tx mut [u8],
        out: &mut dyn FrameSink,
    ) -> RxOutcome<'rx, 'tx> {
        Self::handle_frame_with_metrics(self, now, iface_idx, frame, metrics, tx_buf, out)
    }

    fn poll<'tx>(
        &mut self,
        now: Duration,
        iface_idx: usize,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        Self::poll(self, now, iface_idx, tx_buf)
    }

    fn poll_silently(&mut self, now: Duration) {
        Self::poll_silently(self, now)
    }

    fn ogm_floor(&self) -> usize {
        let groups = core::mem::size_of_val(self.batman.local_mcast_groups());
        let record = if groups == 0 {
            0
        } else {
            core::mem::size_of::<batman::wire::BatmanTvlvHdr>() + groups
        };
        core::mem::size_of::<batman::wire::BatmanOgmPacket>() + record
    }

    fn poll_keepalive<'tx>(&mut self, tx_buf: &'tx mut [u8]) -> Option<LinkFrameData<'tx>> {
        Self::poll_keepalive(self, tx_buf)
    }

    fn num_interfaces(&self) -> usize {
        Self::num_interfaces(self)
    }

    fn self_ident(&self) -> Mac {
        Self::self_ident(self)
    }

    fn encryption(&self) -> Option<Mode> {
        Self::encryption(self)
    }

    fn seed_encryption(&mut self, seed: [u8; 32]) {
        Self::seed_encryption(self, seed)
    }

    fn can_encrypt(&self) -> bool {
        Self::can_encrypt(self)
    }

    fn set_encryption(&mut self, mode: Option<Mode>) {
        Self::set_encryption(self, mode)
    }

    fn accepts_plain(&self, src: Mac) -> bool {
        Self::accepts_plain(self, src)
    }

    fn record_encryption_refusal(&mut self) {
        Self::record_encryption_refusal(self);
    }

    fn seal_hop(
        &mut self,
        iface: usize,
        max_frame: usize,
        dst: Mac,
        protocol: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        Self::seal_hop(self, iface, max_frame, dst, protocol, payload, out)
    }

    fn plain_copy_due(&mut self, iface: usize, dst: Mac) -> bool {
        Self::plain_copy_due(self, iface, dst)
    }

    fn open_hop<'a>(
        &mut self,
        now: Duration,
        iface: usize,
        max_frame: usize,
        dst: Mac,
        src: Mac,
        body: &[u8],
        scratch: &'a mut [u8],
        send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Option<Opened<'a>> {
        Self::open_hop(self, now, iface, max_frame, dst, src, body, scratch, send)
    }

    fn record_rx(&mut self, idx: usize, bytes: usize, now: Duration) {
        Self::record_rx(self, idx, bytes, now);
    }

    fn record_untaggable_drop(&mut self, now: Duration) {
        Self::record_untaggable_drop(self, now);
    }

    fn record_mcast_group_drop(&mut self, dests: usize) {
        CentralRouter::record_mcast_group_drop(self, dests);
    }

    fn poll_ping<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        Self::poll_ping(self, now, tx_buf)
    }

    fn next_ping_after(&self, now: Duration) -> Option<Duration> {
        Self::next_ping_after(self, now)
    }

    fn pace_refloods(&mut self) {
        Self::pace_refloods(self);
    }

    fn poll_reflood<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<(usize, LinkFrameData<'tx>)> {
        Self::poll_reflood(self, now, tx_buf)
    }

    fn next_reflood_after(&self, now: Duration) -> Option<Duration> {
        Self::next_reflood_after(self, now)
    }

    fn poll_delivery<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        Self::poll_delivery(self, now, tx_buf)
    }

    fn void_tracked(&mut self, packet: &[u8]) {
        Self::void_tracked(self, packet);
    }

    fn next_delivery_after(&self, now: Duration) -> Option<Duration> {
        Self::next_delivery_after(self, now)
    }

    fn configure_interface_ogm(
        &mut self,
        idx: usize,
        i_min: Duration,
        i_max: Duration,
        now: Duration,
    ) {
        Self::configure_interface_ogm(self, idx, i_min, i_max, now);
    }

    fn configure_interface_keepalive(
        &mut self,
        idx: usize,
        interval: Option<Duration>,
        now: Duration,
    ) {
        Self::configure_interface_keepalive(self, idx, interval, now);
    }

    fn due_interface(&self, now: Duration) -> Option<usize> {
        Self::due_interface(self, now)
    }

    fn due_keepalive_interface(&self, now: Duration) -> Option<usize> {
        Self::due_keepalive_interface(self, now)
    }

    fn next_broadcast_after(&self, now: Duration) -> Duration {
        Self::next_broadcast_after(self, now)
    }

    fn next_keepalive_after(&self, now: Duration) -> Duration {
        Self::next_keepalive_after(self, now)
    }

    fn on_interface_emitted(&mut self, idx: usize, now: Duration) {
        Self::on_interface_emitted(self, idx, now);
    }

    fn on_keepalive_emitted(&mut self, idx: usize, now: Duration) {
        Self::on_keepalive_emitted(self, idx, now);
    }

    fn get_egress_interface(&mut self, now: Duration, dest: Mac) -> Option<EgressInterface> {
        Self::get_egress_interface(self, now, dest)
    }

    fn link_may_tx(
        &self,
        idx: usize,
        packet_type: Option<BatmanPacketType>,
        class: crate::class::Classified,
    ) -> bool {
        Self::link_may_tx(self, idx, packet_type, class)
    }

    fn record_gated(
        &mut self,
        idx: usize,
        packet_type: Option<BatmanPacketType>,
        class: crate::class::Classified,
    ) {
        Self::record_gated(self, idx, packet_type, class);
    }

    fn classify(&self, packet: &[u8]) -> crate::class::Classified {
        Self::classify(self, packet)
    }

    fn link_features(&self, idx: usize) -> LinkFeatures {
        Self::link_features(self, idx)
    }

    fn set_link_features(&mut self, idx: usize, features: LinkFeatures) {
        Self::set_link_features(self, idx, features);
    }

    fn set_link_speed(&mut self, idx: usize, speed: LinkSpeed) {
        Self::set_link_speed(self, idx, speed);
    }

    fn set_interface_name(&mut self, idx: usize, name: &str) {
        Self::set_interface_name(self, idx, name);
    }

    fn record_tx(&mut self, idx: usize, bytes: usize, now: Duration) {
        Self::record_tx(self, idx, bytes, now);
    }

    fn record_tx_drop(&mut self, idx: usize, drop: TxDrop, now: Duration) -> bool {
        Self::record_tx_drop(self, idx, drop, now)
    }

    fn record_staged(&mut self, accepted: usize, refused: usize) -> bool {
        Self::record_staged(self, accepted, refused)
    }

    fn originator_count(&self) -> usize {
        Self::originator_count(self)
    }

    fn set_auth(&mut self, auth: Self::Auth) {
        Self::set_auth(self, auth);
    }

    fn set_auth_time(&mut self, now: Duration, wall: wayfinder_auth::Clocked) {
        CentralRouter::set_auth_time(self, now, wall);
    }

    fn auth_mut(&mut self) -> Option<&mut Self::Auth> {
        Self::auth_mut(self)
    }

    fn auth(&self) -> Option<&Self::Auth> {
        Self::auth(self)
    }

    fn handle_local<'tx>(
        &mut self,
        now: Duration,
        dest: Mac,
        payload: &[u8],
        tx_buf: &'tx mut [u8],
    ) -> Result<LocalFrame<'tx>, LocalSendError> {
        Self::handle_local(self, now, dest, payload, tx_buf)
    }

    fn handle_local_mcast(
        &mut self,
        now: Duration,
        dests: &[Mac],
        payload: &[u8],
        tx_buf: &mut [u8],
        out: &mut dyn FrameSink,
    ) -> Result<(), LocalSendError> {
        Self::handle_local_mcast(self, now, dests, payload, tx_buf, out)
    }

    fn mcast_plan(&self, group: Mac) -> McastPlan {
        Self::mcast_plan(self, group)
    }

    fn mcast_targets(&self, group: Mac) -> impl Iterator<Item = Mac> + '_ {
        Self::mcast_targets(self, group)
    }

    fn set_local_mcast_groups(&mut self, now: Duration, groups: &[Mac]) {
        Self::set_local_mcast_groups(self, now, groups);
    }

    fn ingest_revocation(
        &mut self,
        record: &wayfinder_auth::RevocationRecord,
        now: Duration,
    ) -> bool {
        Self::ingest_revocation(self, record, now)
    }

    fn restore_revocations<'a>(
        &mut self,
        records: impl IntoIterator<Item = &'a wayfinder_auth::RevocationRecord>,
        now: Duration,
    ) -> usize {
        Self::restore_revocations(self, records, now)
    }

    fn take_revocation_restore_needed(&mut self) -> bool {
        Self::take_revocation_restore_needed(self)
    }

    fn self_revocation_pending(&self) -> bool {
        Self::self_revocation_pending(self)
    }

    fn take_self_revocation(&mut self) -> Option<wayfinder_auth::RevocationRecord> {
        Self::take_self_revocation(self)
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
> RouterAuthOps
    for CentralRouter<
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
    fn poll_challenge<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<(Mac, LinkFrameData<'tx>)> {
        CentralRouter::poll_challenge(self, now, tx_buf)
    }

    fn challenge_covers(&self, neighbor: Mac, idx: usize) -> bool {
        CentralRouter::challenge_covers(self, neighbor, idx)
    }

    fn next_challenge_after(&self, now: Duration) -> Option<Duration> {
        CentralRouter::next_challenge_after(self, now)
    }

    fn poll_renewal<'tx>(
        &mut self,
        now: Duration,
        tx_buf: &'tx mut [u8],
    ) -> Option<LinkFrameData<'tx>> {
        CentralRouter::poll_renewal(self, now, tx_buf)
    }

    fn next_renewal_after(&self, now: Duration) -> Option<Duration> {
        CentralRouter::next_renewal_after(self, now)
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use interfaces::frame::LinkFrame;
    use interfaces::frame::Mac;
    use interfaces::link::LinkMetrics;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    use crate::CentralRouter;
    use crate::EgressInterface;
    use crate::features::LinkFeatures;
    use crate::router_ops::RouterOps;

    /// Compact `u8` → `Mac`, matching the router/engine test convention.
    fn mac(n: u8) -> Mac {
        Mac([0, 0, 0, 0, 0, n])
    }

    /// Serialise a `LinkFrame`, Ethernet-shaped: `[dst][src][proto BE][payload]`.
    fn link_frame_bytes(src: u8, dst: u8, payload: &[u8]) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec::Vec::new();
        v.extend_from_slice(mac(dst).as_bytes());
        v.extend_from_slice(mac(src).as_bytes());
        v.extend_from_slice(&crate::DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    crate::define_profile! {
        /// A constrained node: a couple of radios and a handful of peers.
        pub tiny {
            originators: 16,
            interfaces: 2,
            mcast_members: 8,
            local_mcast: 4,
            ident_table: 16,
            ident_live: 12,
            link_quality: 16,
            neighbor_keys: 8,
            revoked: 4,
            in_flight_cert_requests: 2,
            pending_replies: 2,
            max_frame_len: 256,
        }
    }

    type TinyRouter = crate::router_for!(tiny);

    /// The whole point of the trait: **one** generic signature, naming a single
    /// type parameter instead of thirteen const arguments, drives a router at any
    /// capacity profile.
    ///
    /// Returns the OGM this router emitted, so the caller can assert the
    /// generic path produced real work rather than silently doing nothing.
    fn drive_one_ogm<R: RouterOps>(
        router: &mut R,
        tx_buf: &mut [u8],
    ) -> Option<alloc::vec::Vec<u8>> {
        router.configure_interface_ogm(
            0,
            Duration::from_secs(1),
            Duration::from_secs(8),
            Duration::ZERO,
        );

        // Advance to whenever interface 0 first becomes due — Trickle picks the
        // exact instant, so don't hard-code the schedule.
        let mut now = Duration::ZERO;
        while router.due_interface(now).is_none() && now < Duration::from_secs(60) {
            now += Duration::from_millis(100);
        }

        let due = router.due_interface(now)?;
        let frame = router.poll(now, due, tx_buf)?;
        let emitted = frame.payload.to_vec();
        router.on_interface_emitted(due, now);
        router.record_tx(due, emitted.len(), now);

        Some(emitted)
    }

    /// `ogm_floor` is the payload `produce_periodic_broadcast` writes next (design
    /// 45 §3.4): the bare OGM plus a multicast TVLV naming every joined group. A
    /// driver that hands `poll` a buffer shorter than that has the engine write
    /// out of bounds, and one that asks for more keeps a node off links it fits.
    #[test]
    fn ogm_floor_is_the_ogm_the_engine_writes() {
        fn check<R: RouterOps>(router: &mut R, joined: usize) {
            let mut tx = [0u8; 1500];
            let written = router
                .poll(Duration::ZERO, 0, &mut tx)
                .expect("an OGM is produced")
                .payload
                .len();
            assert_eq!(router.ogm_floor(), written);
            let groups = if joined == 0 { 0 } else { 4 + joined * 6 };
            assert_eq!(written, 18 + groups, "{joined} groups");
        }
        let groups: alloc::vec::Vec<Mac> = (0..=u8::MAX)
            .map(|n| Mac([0x01, 0x00, 0x5e, 0, 1, n]))
            .collect();

        let mut router: CentralRouter = CentralRouter::new(mac(1));
        // The engine keeps as many groups as the profile holds.
        for (named, joined) in [(0, 0), (1, 1), (16, 16), (256, 16)] {
            router.set_local_mcast_groups(Duration::ZERO, &groups[..named]);
            check(&mut router, joined);
        }
        let mut tiny = TinyRouter::with_capacities(mac(1));
        tiny.set_local_mcast_groups(Duration::ZERO, &groups);
        check(&mut tiny, 4);
    }

    /// The contract, stated once: the same generic function drives the default
    /// (default) profile and a constrained profile, and both originate the *same*
    /// OGM. Capacity is a memory decision, never a behavioural one — so if this
    /// diverges, the trait is leaking capacity into behaviour.
    #[test]
    fn one_generic_signature_drives_both_profiles_identically() {
        let mut default_router: CentralRouter = CentralRouter::new(mac(1));
        let mut tiny = TinyRouter::with_capacities(mac(1));

        let mut default_buf = [0u8; 256];
        let mut tiny_buf = [0u8; 256];

        let default_ogm = drive_one_ogm(&mut default_router, &mut default_buf)
            .expect("default router emits an OGM");
        let tiny_ogm = drive_one_ogm(&mut tiny, &mut tiny_buf).expect("tiny emits an OGM");

        assert_eq!(
            default_ogm, tiny_ogm,
            "a capacity profile must not change the OGM a node originates"
        );
    }

    /// The trait must carry the whole hot path `wayfinder-driver-core` needs,
    /// including the widest signature in the router
    /// (`handle_frame_with_metrics`). Receiving a peer's OGM through the trait
    /// must reach the routing tables — proving the methods delegate to real
    /// state rather than compiling as inert stubs.
    #[test]
    fn receiving_a_peer_ogm_through_the_trait_populates_the_routing_table() {
        let mut originator: CentralRouter = CentralRouter::new(mac(2));
        let mut tx = [0u8; 256];
        let ogm = drive_one_ogm(&mut originator, &mut tx).expect("originator emits an OGM");

        fn receive<R: RouterOps>(router: &mut R, payload: &[u8]) -> usize {
            let bytes = link_frame_bytes(2, 0xff, payload);
            let frame = LinkFrame::ref_from_bytes(&bytes).expect("valid link frame");
            let mut tx = [0u8; 256];
            router.handle_frame_with_metrics(
                Duration::from_secs(1),
                0,
                frame,
                LinkMetrics::default(),
                &mut tx,
                &mut (),
            );
            router.originator_count()
        }

        let mut default_router: CentralRouter = CentralRouter::new(mac(1));
        let mut tiny = TinyRouter::with_capacities(mac(1));

        assert_eq!(
            receive(&mut default_router, &ogm),
            1,
            "default router should learn the originator through the trait"
        );
        assert_eq!(
            receive(&mut tiny, &ogm),
            1,
            "tiny router should learn the same originator through the same signature"
        );
    }

    /// Per-link participation gating has to round-trip through the trait, since
    /// the driver shells consult it on every egress decision.
    #[test]
    fn link_features_round_trip_through_the_trait() {
        fn gate<R: RouterOps>(router: &mut R) -> (bool, bool) {
            let before = router.link_may_tx(0, None, crate::class::Classified::CONTROL);
            let off = LinkFeatures {
                tx_ogm: false,
                ..Default::default()
            };
            router.set_link_features(0, off);
            (before, router.link_features(0).tx_ogm)
        }

        let mut tiny = TinyRouter::with_capacities(mac(1));
        let (before, after) = gate(&mut tiny);
        assert!(before, "a fresh link defaults to full participation");
        assert!(!after, "the trait must write through to the router's gate");
    }

    /// Egress resolution is what all three driver shells' `dispatch` calls, so
    /// it must be reachable generically.
    #[test]
    fn egress_resolution_is_reachable_generically() {
        fn resolve<R: RouterOps>(router: &mut R) -> Option<EgressInterface> {
            router.get_egress_interface(Duration::from_secs(1), Mac::BROADCAST)
        }

        let mut tiny = TinyRouter::with_capacities(mac(1));
        assert!(
            matches!(resolve(&mut tiny), Some(EgressInterface::All)),
            "a broadcast destination floods every interface"
        );
    }

    /// The auth seam is the one place the trait cannot simply hand back a
    /// concrete type: `OgmAuth` is itself const-generic over four capacities.
    /// It is reached through an associated type, so generic code can tag a
    /// directed frame without naming any of them.
    #[test]
    fn auth_is_reachable_through_an_associated_type() {
        fn auth_off<R: RouterOps>(router: &mut R) -> bool {
            router.auth_mut().is_none()
        }

        let mut tiny = TinyRouter::with_capacities(mac(1));
        assert!(
            auth_off(&mut tiny),
            "a fresh router has no auth installed, reported through the associated type"
        );
    }
}
