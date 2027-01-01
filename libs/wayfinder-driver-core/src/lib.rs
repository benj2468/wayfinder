//! Shared, `no_std` router-orchestration logic for the wayfinder drivers.
//!
//! All three driver shells — the `std`/tokio [`wayfinder-driver`], the
//! `no_std` [`wayfinder-embedded-driver`], and the synchronous
//! [`wayfinder-tick-driver`] — turn the same three inputs into the same
//! outgoing frames: a received mesh frame, a due periodic OGM, and (later) a
//! host frame.  That translation is the logic here.  It is deliberately
//! **synchronous and allocation-free**: it plans each outgoing frame into an
//! [`OutgoingFrame`] borrowing the caller's transmit scratchpad and hands it to
//! a [`MeshSink`], which copies it into whatever staging the driver uses
//! (`Vec` on the host, `heapless::Vec` on embedded) before the scratchpad is
//! reused.
//!
//! The transmit side is shared the same way: [`plan_dispatch`] makes the whole
//! outgoing decision — authenticate the frame, resolve its egress, apply
//! the per-link transmit gate — and returns *how much to
//! send* and *which interfaces* to send it on.  What stays in each driver is
//! only the async event loop, the interface set, and the actual I/O for the
//! interfaces in that plan: "one behavior, three loops".
//!
//! # The whole surface
//!
//! A shell's event loop has three arms, and each maps to one call here:
//!
//! | event-loop arm | call |
//! |---|---|
//! | a link produced a `recv` result | [`handle_link_result`] |
//! | the periodic timer fired | [`poll_due_all`] |
//! | a staged frame is ready to go out | [`plan_dispatch`] |
//!
//! The first two hand their results to a [`MeshSink`]; the third returns a
//! [`DispatchPlan`]. [`handle_mesh_frame`], [`poll_due_ogms`] and
//! [`poll_due_keepalives`] sit underneath and are exposed for callers that need
//! one step in isolation — deterministic stepping in tests, mostly.
//!
//! Everything else — authenticating a directed frame on the way in or out,
//! resolving egress, gating each link — is internal, deliberately: a shell that
//! reached past these could apply half the policy.
//!
//! A shell that stores the revocation list also holds a [`RevocationLog`] and
//! calls [`RevocationLog::sync`] from its loop, or splits that into
//! [`RevocationLog::prepare`] and [`RevocationLog::complete`] to write off it.
//!
//! [`wayfinder-tick-driver`]: https://docs.rs/wayfinder-tick-driver
//! [`wayfinder-driver`]: https://docs.rs/wayfinder-driver
//! [`wayfinder-embedded-driver`]: https://docs.rs/wayfinder-embedded-driver
#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod revocation_log;

pub use revocation_log::RevocationLog;
pub use revocation_log::RevocationLogError;
pub use revocation_log::RevocationStep;
pub use revocation_log::RevocationSync;
pub use revocation_log::RevocationWrite;
pub use revocation_log::RevocationWritten;
pub use revocation_log::SAVE_BURST;
pub use revocation_log::SAVE_REFILL;

use core::time::Duration;

use heapless::Vec as HVec;
use interfaces::engine::FrameSink;
use interfaces::frame::LinkFrameData;
use interfaces::link::LinkError;
use interfaces::link::LinkMetrics;
use tracing::trace;
use tracing::warn;
use wayfinder::DEFAULT_BATMAN_ETHER_TYPE;
use wayfinder::EgressInterface;
use wayfinder::auth::CHALLENGE_NONCE_LEN;
use wayfinder::auth::DIRECTED_TRAILER_LEN;
use wayfinder::auth::FANOUT_TRAILER_LEN;
use wayfinder::auth::fit_relayed_ogm;
use wayfinder::batman::MAX_MCAST_DESTS;
use wayfinder::batman::wire::BatmanNextHopChallengePacket;
use wayfinder::batman::wire::BatmanPacketType;
use wayfinder::batman::wire::McastAuthForm;
use wayfinder::batman::wire::McastPacketView;
use wayfinder::batman::wire::write_mcast;
use wayfinder::class::Classified;
use wayfinder::class::TrafficClass;
use wayfinder::interfaces::frame::LinkFrame;
use wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN;
use wayfinder::interfaces::frame::Mac;
use wayfinder::link::FanOut;
use wayfinder::link::Received;
use wayfinder::linksec;
use wayfinder::load::TxDrop;
use wayfinder::router_ops::OgmAuthOps;
use wayfinder::router_ops::RouterAuthOps;
use wayfinder::router_ops::RouterOps;
use wayfinder_alarm::AlarmKind;
use wayfinder_alarm::NodeId;
use wayfinder_alarm::Severity;
use wayfinder_alarm::Subject;
use wayfinder_alarm::alarm;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// How an [`OutgoingFrame`] is fanned out onto the mesh interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Egress {
    /// Let the router pick the egress (`get_egress_interface`): a metric-driven
    /// single interface for a unicast, or every interface for a
    /// broadcast/flood.
    ///
    /// **A flood goes out every interface, including the one a re-flood arrived
    /// on** — there is deliberately no interface-level split-horizon, because
    /// one interface is not one neighbor. On a radio whose peers are out of
    /// range of each other, or a `UdpMulti` link with one tunnel per peer, the
    /// ingress interface is the only path to whoever missed the original.
    /// This is the canonical statement of that rule; elsewhere points here.
    ///
    /// Loop protection lives in the engine: a node drops the copy that comes
    /// back to it as its own originator, and every other copy is stopped by a
    /// per-originator seqno **high-water mark** (separate ones for OGMs and
    /// broadcasts). That is a watermark, not set membership — it resets when an
    /// originator record is evicted or purged, and is not wraparound-aware.
    /// The exclusion this replaced masked neither: it never bounded a loop
    /// across a cyclic mesh, only the immediate one-hop echo.
    ///
    /// Costs N² OGM frames per Trickle round on a shared segment of N nodes,
    /// where it cost N; see `flooding_every_interface_costs_a_quadratic_number_of_ogms`.
    Auto,
    /// Send out exactly one interface by index, bypassing the router's egress
    /// choice — used for per-link OGM emission on each link's own Trickle
    /// schedule, and for host data whose link the router settled when it built
    /// the frame ([`pinned`](Self::pinned)).
    ///
    /// Also bypasses the per-link **transmit gate**, deliberately: the emitter
    /// (`poll_due_ogms`, `handle_local`) has already consulted that link's
    /// gate, and gating again here would be both redundant and wrong.
    Iface(usize),
}

impl Egress {
    /// The egress of a frame from [`handle_local`](RouterOps::handle_local),
    /// given its [`egress`](wayfinder::LocalFrame::egress).
    pub fn pinned(egress: Option<usize>) -> Self {
        egress.map_or(Self::Auto, Self::Iface)
    }
}

/// One frame to put on the mesh, plus how to fan it out.
///
/// `payload` borrows the caller's transmit scratchpad, which is reused on the
/// next planning call, so a [`MeshSink`] must copy it before returning from
/// [`emit`](MeshSink::emit).
pub struct OutgoingFrame<'a> {
    /// Destination ident (a next-hop neighbor, or [`Mac::BROADCAST`] for a
    /// flood).
    pub dst: Mac,
    /// EtherType-style protocol identifier stamped on the link frame.
    pub protocol: u16,
    /// Serialized payload to transmit, borrowed from the transmit scratchpad.
    pub payload: &'a [u8],
    /// How to dispatch this frame onto the mesh interfaces.
    pub egress: Egress,
}

/// Where a driver receives the frames the shared planning logic produces.
///
/// The planning functions call [`emit`](Self::emit) once per outgoing mesh
/// frame and [`deliver_local`](Self::deliver_local) for any payload bound for
/// the local host device.  A router-only node (no host device) leaves
/// `deliver_local` at its default no-op.
pub trait MeshSink {
    /// Accept one frame bound for the mesh, returning `false` if it could not
    /// be taken.  The implementation **must** copy `frame.payload` before
    /// returning — it borrows a scratchpad reused on the next planning call.
    ///
    /// The return value exists for multicast: a collapsed fan-out frame is the
    /// largest this path produces, so it is the one a bounded `heapless` stage
    /// refuses first, and the caller must know in order to fall back to the
    /// directed copies it would otherwise have skipped. A shell whose staging
    /// cannot fail returns `true` unconditionally.
    #[must_use = "a refused frame is lost; the caller must fall back or count it"]
    fn emit(&mut self, frame: OutgoingFrame<'_>) -> bool;

    /// Whether [`emit`](Self::emit) would find room for another frame. Asked
    /// before taking something that could wait for the next pass instead of
    /// being refused and lost. Defaults to `true`, for staging that grows.
    fn has_room(&self) -> bool {
        true
    }

    /// Accept one inner payload bound for the local host device.  Defaults to a
    /// no-op for nodes that route only and have no host device to deliver to.
    fn deliver_local(&mut self, inner: &[u8]) {
        let _ = inner;
    }
}

/// Which proof a BATMAN sub-type must carry when auth is on.
///
/// **Decided by the sub-type, never by the link-layer destination.** The two
/// are unrelated fields, both attacker-chosen on an injected frame, and keying
/// the requirement on the link dst is what let a `Unicast`/`Mcast` wear a group
/// MAC to skip the check while still being delivered or relayed by its *inner*
/// `dest` — an unauthenticated injection primitive into the directed data
/// plane, and (via a relay's own re-tagging on the forward) a way to launder
/// outsider bytes onto a node that never shared a medium with the attacker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequiredProof {
    /// No trailer: the packet is either one-to-many (a pairwise key cannot
    /// cover a flood) or self-authenticating.
    None,
    /// The per-neighbour pairwise tag every directed frame carries.
    Tag,
    /// The same pairwise tag as [`Tag`](Self::Tag), with freshness taken from
    /// a challenge nonce instead of the replay counter — the next-hop proof
    /// *response*, and nothing else.
    ///
    /// Same trailer, same tag, same forgery resistance; the only difference is
    /// that a counter behind our high-water for the sender is held pending its
    /// nonce rather than refused outright. It exists because the counter is a
    /// peer's in-memory sequence that restarts at zero on reboot, which would
    /// otherwise leave a returning member unable to prove itself — the proof
    /// frames being directed frames themselves — and so permanently unroutable
    /// while its OGMs kept it visible. See
    /// [`OgmAuth::verify_directed_nonce_fresh`] for the full argument.
    ///
    /// [`OgmAuth::verify_directed_nonce_fresh`]: wayfinder::auth::OgmAuth::verify_directed_nonce_fresh
    NonceTag,
    /// The sender's own signature, for a multicast frame one transmission
    /// carries to several next hops at once (design 17 §4.4).
    Fanout,
    /// Drop the frame outright: it named a proof this build cannot demand.
    Drop,
}

impl RequiredProof {
    /// How many trailer bytes this proof occupies behind the frame body.
    ///
    /// The length is a *consequence* of the proof, never a substitute for it:
    /// recovering "which verifier" by comparing a length back against a
    /// constant is how a third site came to reach for the wrong one, leaving
    /// 48 bytes of signature attached to a frame that had verified. Since
    /// [`NonceTag`](Self::NonceTag) joined [`Tag`](Self::Tag) at the same
    /// length that is no longer merely unwise but impossible: the two directed
    /// forms are indistinguishable by length and differ only in the freshness
    /// rule, so a length can no longer name a verifier even in principle.
    const fn trailer_len(self) -> usize {
        match self {
            Self::None | Self::Drop => 0,
            Self::Tag | Self::NonceTag => DIRECTED_TRAILER_LEN,
            Self::Fanout => FANOUT_TRAILER_LEN,
        }
    }
}

/// Classify `payload`'s BATMAN sub-type.
///
/// The exemptions are the packets for which a pairwise tag is either impossible
/// or redundant, and nothing else:
///
/// * [`Ogm`](BatmanPacketType::Ogm), [`Bcast`](BatmanPacketType::Bcast) and
///   [`Keepalive`](BatmanPacketType::Keepalive) are one-to-many — a per-neighbor
///   key cannot cover a flood. An OGM and a keep-alive carry the originator's
///   own signature instead; a `Bcast` carries nothing, which is the documented
///   scope limit in [`wayfinder::auth`].
/// * [`CertReq`](BatmanPacketType::CertReq) and
///   [`CertReply`](BatmanPacketType::CertReply) are addressed like directed
///   frames but self-authenticating: each carries its own signature, and
///   requiring a pairwise tag would make lazy cert distribution unable to
///   bootstrap the very keys that tag needs.
///
/// [`RenewReq`](BatmanPacketType::RenewReq) and
/// [`RenewReply`](BatmanPacketType::RenewReply) are self-authenticating in the
/// same way and are still **not** exempt, which is the one place that
/// distinction is worth spelling out. The cert-control exemption is bought by a
/// circularity — the exchange supplies the keys the tag would need — and
/// renewal has none: a node renewing is by definition still holding a valid
/// certificate and routing authenticated (design 24 §2.2), so it already holds
/// a pairwise key with the neighbour it is handing the frame to. Exempting them
/// would buy nothing and would let a party with no credential at all put
/// renewal traffic into the mesh for the authority to spend verification on.
///
/// [`Mcast`](BatmanPacketType::Mcast) is the one sub-type with a *choice* of
/// proof, and the choice is read from its `form` header byte. That byte is
/// attacker-chosen like every other, which is safe here for a reason worth
/// stating precisely: **no value of it reaches an unauthenticated path.** Both
/// defined values are proofs and every other value is
/// [`Drop`](RequiredProof::Drop), so flipping the byte only chooses the check
/// the forger fails — and since each proof covers the header, flipping it also
/// invalidates the proof that was there. What `8ab9285` fixed was not that an
/// attacker picked the branch, but that one branch was no check at all.
///
/// Everything else requires a tag, including a sub-type this build does not
/// recognise. `BatmanEngine::handle_rx` drops an unknown type anyway, so
/// failing closed costs nothing.
fn required_proof(payload: &[u8]) -> RequiredProof {
    match payload.first().copied().and_then(BatmanPacketType::from_u8) {
        Some(
            BatmanPacketType::Ogm
            | BatmanPacketType::Bcast
            | BatmanPacketType::Keepalive
            | BatmanPacketType::CertReq
            | BatmanPacketType::CertReply,
        ) => RequiredProof::None,
        // The form byte sits at a fixed offset in the multicast header. A
        // payload too short to hold it cannot name a proof, so it is dropped
        // rather than guessed at.
        Some(BatmanPacketType::Mcast) => {
            match payload.get(4).copied().map(McastAuthForm::from_u8) {
                Some(Some(McastAuthForm::Tag)) => RequiredProof::Tag,
                Some(Some(McastAuthForm::Signature)) => RequiredProof::Fanout,
                _ => RequiredProof::Drop,
            }
        }
        Some(
            BatmanPacketType::Unicast
            // The tag these carry is made once, by the far end, so it says
            // nothing about who is on this link.
            | BatmanPacketType::UnicastTracked
            | BatmanPacketType::UnicastTrackedOpen
            | BatmanPacketType::DeliveryReport
            | BatmanPacketType::DeliveryReportOpen
            | BatmanPacketType::EchoRequest
            | BatmanPacketType::EchoReply
            | BatmanPacketType::NextHopChallenge
            | BatmanPacketType::RenewReq
            | BatmanPacketType::RenewReply
            // Only open meshes send one, and with auth off nothing is checked.
            // An authenticated node has no use for it, so it fails closed.
            | BatmanPacketType::OgmEcho,
        ) => RequiredProof::Tag,
        // The one sub-type carrying its own freshness. A response answers a
        // nonce its receiver issued and consumes on use, so replaying one
        // proves nothing; the *challenge* stays behind the replay window,
        // because its nonce is checked by nobody and a replay of it would buy
        // an attacker a tag and a transmission from the victim.
        //
        // That asymmetry is load-bearing and easy to "tidy" away. It means a
        // rebooted node's own challenges never re-anchor the peer that stayed
        // up, so recovery only ever starts from the peer that did *not*
        // reboot: it challenges, the reborn node's response takes this path,
        // the high-water re-anchors, and only then can the reborn node's own
        // challenges get through. Symmetrising the two sub-types would restore
        // the replay primitive above and buy nothing.
        Some(BatmanPacketType::NextHopResponse) => RequiredProof::NonceTag,
        // Unrecognised sub-type, or an empty payload: fail closed.
        None => RequiredProof::Tag,
    }
}

/// `frame` without the bytes an Ethernet card added to reach its 60-byte
/// minimum.
///
/// The trailer is found from the end of the frame, so padding behind it makes
/// a genuine tag fail. Only a next-hop challenge needs this: every other tagged
/// packet is long enough not to be padded, or carries a body of its own length.
/// (An echo with a 1 or 2-byte body is still lost: nothing in it says where the
/// body ends.) A challenge's size is fixed, so whatever follows is not part of
/// it, and the tag still covers everything that is kept.
fn without_padding(frame: &LinkFrame) -> &LinkFrame {
    const CHALLENGE_LEN: usize =
        size_of::<BatmanNextHopChallengePacket>() + CHALLENGE_NONCE_LEN + DIRECTED_TRAILER_LEN;
    let excess = frame.payload.len().saturating_sub(CHALLENGE_LEN);
    if excess == 0
        || frame.payload.first().copied() != Some(BatmanPacketType::NextHopChallenge.as_u8())
    {
        return frame;
    }
    let bytes = frame.as_bytes();
    bytes
        .get(..bytes.len() - excess)
        .and_then(|bytes| LinkFrame::ref_from_bytes(bytes).ok())
        .unwrap_or(frame)
}

/// Verify and strip the authentication trailer from a directed data-plane frame
/// when auth is enabled, returning the frame to route on: the original frame
/// (auth off, or a sub-type that carries no pairwise tag), a shorter *view*
/// over the same bytes with the trailer dropped, or `None` if the frame must be
/// dropped (bad/missing tag from an unverified or foreign neighbor, or a
/// pairwise-tagged frame the link layer addressed to some other hop).
fn strip_directed<'a, R: RouterOps>(router: &mut R, frame: &'a LinkFrame) -> Option<&'a LinkFrame> {
    // Read before the mutable borrow of `auth` below, which lasts to the end.
    let this_hop = router.self_ident();
    // Tagged-or-not is `required_proof`'s call, from the sub-type alone
    // and never from `frame.dst` — see its doc for why. With auth off nothing
    // is tagged at all.
    let Some(auth) = router.auth_mut() else {
        return Some(frame);
    };
    if frame.protocol.get() != DEFAULT_BATMAN_ETHER_TYPE {
        return Some(frame);
    }
    let frame = without_padding(frame);
    let proof = required_proof(&frame.payload);
    let trailer_len = proof.trailer_len();
    match proof {
        RequiredProof::None => return Some(frame),
        RequiredProof::Tag | RequiredProof::NonceTag | RequiredProof::Fanout => {}
        RequiredProof::Drop => {
            // A multicast frame naming a proof this build cannot demand. Never
            // a fallback to trying the other verifier: with the payload running
            // to the end of the frame there is no way to tell where a trailer
            // begins without being told, so trying both would be an oracle.
            trace!(src = ?frame.src, "drop: multicast naming an unknown auth form");
            return None;
        }
    }

    // A pairwise-tagged frame is handed to one hop at a time, and the
    // link-layer `dst` names that hop — the final destination rides in the
    // BATMAN header instead. So a unicast `dst` naming some *other* node says
    // this frame was never for this hop: a fan-out copy of a
    // `poll_due_challenges` emission, or a neighbor's unicast to another
    // neighbor overheard on a shared medium (raw L2 on a LAN segment, the LoRa
    // broadcast medium, BLE advertising). Dropped here with a `trace!` and
    // pointedly *without* the alarm below, which is what turned a healthy
    // mesh's own challenge fan-out into a permanent `UnauthenticatedTraffic`
    // row against an honest neighbor (design 09 §8.12).
    //
    // Three boundaries, each load-bearing and none of them tidy-able:
    //
    // * **Only the pairwise proofs.** `Fanout` is deliberately not gated:
    //   `verify_fanout` is an Ed25519 signature by `src` over the frame and
    //   takes no `dst` at all, so here the check would be a genuinely *new*
    //   refusal rather than a restatement of the verifier — and it would
    //   quietly promote "Signature form implies a group `dst`" into a
    //   receive-side invariant, where today it is only a property of the one
    //   emitter (`flush_mcast_groups` always broadcasts a merged frame).
    //   `Tag`/`NonceTag` are the opposite: the tag is keyed on
    //   `K(sender, dst)` and this node verifies with `K(self, src)`, so a
    //   frame addressed elsewhere could never have verified here and the gate
    //   only moves the drop earlier. Earlier *does* buy one thing — a sender
    //   that tags for us while writing a third party's `dst` can no longer
    //   advance our replay high-water from a frame that was not ours.
    // * **Never on a group `dst`.** A group address still reaches the
    //   verifier, exactly as before — see
    //   `a_tagged_unicast_is_accepted_even_under_a_group_link_dst` for why
    //   rejecting there would be wrong. The alarm therefore remains reachable
    //   under a group `dst`; what it is no longer spent on is a frame handed
    //   to a different hop.
    // * **An unrecognised sub-type is caught here too.** The engine would drop
    //   it anyway; what this removes is the false alarm that came with it.
    //
    // The check can only ever *narrow* what is accepted, and only on a value
    // naming a third party, so an attacker choosing `dst` can use it to drop
    // its own frames and nothing else.
    if matches!(proof, RequiredProof::Tag | RequiredProof::NonceTag)
        && !frame.dst.is_multicast()
        && frame.dst != this_hop
    {
        trace!(
            src = ?frame.src,
            dst = ?frame.dst,
            sub_type = ?frame.payload.first().copied().and_then(BatmanPacketType::from_u8),
            "drop: directed frame addressed to another hop"
        );
        return None;
    }

    let Some(body_len) = frame.payload.len().checked_sub(trailer_len) else {
        // Too short to even hold the trailer — a malformed/foreign frame.
        trace!(src = ?frame.src, len = frame.payload.len(), "drop: directed frame too short for auth trailer");
        return None;
    };
    let (inner, trailer) = frame.payload.split_at(body_len);
    // Exhaustive on purpose — no `_` arm. This is one of the two sites that
    // choose a *verifier*, and the dangerous direction is a future variant
    // silently inheriting `NonceTag`'s counter exemption. Naming every variant
    // makes adding one a compile error here rather than a security decision
    // made by omission.
    let ok = match proof {
        RequiredProof::Fanout => auth.verify_fanout(frame.src, inner, trailer),
        RequiredProof::NonceTag => auth.verify_directed_nonce_fresh(frame.src, inner, trailer),
        RequiredProof::Tag => auth.verify_directed(frame.src, inner, trailer),
        // Both returned above.
        RequiredProof::None | RequiredProof::Drop => return None,
    };
    if !ok {
        // Unverified/foreign neighbor or a replayed counter — drop rather than
        // route an unauthenticated directed frame.
        //
        // `dst` and the sub-type are both recorded because together they are
        // what distinguishes the two causes. A directed sub-type under a *group*
        // link dst is structurally impossible from an honest sender — it is the
        // group-MAC bypass being attempted — while the same record with a
        // unicast dst is the far commoner "peer has not finished enrolling".
        // Without these fields the two are byte-identical, and a node under
        // attack reads as a node with a slow enrollment.
        trace!(
            src = ?frame.src,
            dst = ?frame.dst,
            sub_type = ?frame.payload.first().copied().and_then(BatmanPacketType::from_u8),
            group_dst = frame.dst.is_multicast(),
            "drop: directed frame failed pairwise auth"
        );
        // And flag it, once per source however long the stream runs. Raised on
        // every frame on purpose: the board coalesces by `(kind, subject)`, so
        // a flood of these is one row with a count rather than one row each —
        // which is exactly why the detector needs no rate limiter of its own.
        //
        // `Info`, not `Warning`: a single frame from a peer that has not
        // finished enrolling looks identical to one from a peer that never
        // will, and the first is the commoner explanation. What separates them
        // is the row's count, which an operator reads.
        alarm!(
            Severity::Info,
            AlarmKind::UnauthenticatedTraffic,
            Subject::Node(NodeId::new(&frame.src.0)),
            "body_len={}",
            body_len
        );
        return None;
    }

    // Reinterpret the frame's own bytes minus the trailer — a shorter view over
    // the same buffer (no copy) — so the engine sees only the real payload and
    // never forwards or delivers the tag bytes.
    //
    // Neither failure below uses `?`/`.ok()`: this frame *authenticated*, and
    // the verifier above has already spent its replay counter, so a
    // retransmission would be refused as a replay. (A `NonceTag` frame behind
    // the high-water is the one exception, and it is a proof response — losing
    // it costs one challenge round, not the frame.) Losing it here is
    // unrecoverable and must never be silent. Both arms are this node's own
    // invariant breaking rather than a peer's malformed input — but a member's
    // tag had to verify first, which bounds the rate, so they stay `trace!`
    // alongside every other drop on this path.
    let full = frame.as_bytes();
    let strip_len = full.len() - trailer_len;
    let Some(bytes) = full.get(..strip_len) else {
        trace!(
            src = ?frame.src,
            full_len = full.len(),
            "drop: authenticated frame too short to re-view without its trailer"
        );
        return None;
    };
    match LinkFrame::ref_from_bytes(bytes) {
        Ok(stripped) => Some(stripped),
        Err(_) => {
            trace!(
                src = ?frame.src,
                len = bytes.len(),
                "drop: authenticated frame failed to re-parse after stripping its trailer"
            );
            None
        }
    }
}

/// Finalize a directed data-plane frame for transmit, appending a pairwise auth
/// tag when one is required, and return **how many bytes to actually send**.
///
/// `buf` holds the frame body in `buf[..body_len]` and must reserve at least
/// [`DIRECTED_TRAILER_LEN`] spare bytes after it (`buf.len() >= body_len +
/// DIRECTED_TRAILER_LEN`) for the tag to be written into; the caller owns the
/// buffer, so reserving that space is its concern.  Returns:
///
/// * `Some(body_len)` — send the body untagged: auth is disabled, or
///   [`required_proof`] exempts this sub-type (see its doc for which
///   ones, and why each either cannot carry a pairwise tag or need not).
/// * `Some(body_len + DIRECTED_TRAILER_LEN)` — the tag was written; send the
///   body plus trailer.
/// * `None` — auth is on but the frame can't be tagged (no verified key for
///   `dst` yet, or the pairwise counter is exhausted); the caller must **drop**
///   it rather than emit it in the clear.
///
/// [`DIRECTED_TRAILER_LEN`]: wayfinder::auth::DIRECTED_TRAILER_LEN
fn tag_directed_into<R: RouterOps>(
    router: &mut R,
    now: Duration,
    dst: Mac,
    protocol: u16,
    body_len: usize,
    buf: &mut [u8],
) -> Option<usize> {
    // The same rule the receiver applies, read off the same field, so the two
    // halves cannot drift: a sub-type `required_proof` would refuse
    // untagged on ingress is never emitted untagged either.
    let proof = if protocol == DEFAULT_BATMAN_ETHER_TYPE {
        required_proof(&buf[..body_len])
    } else {
        RequiredProof::None
    };

    let Some(auth) = router.auth_mut() else {
        // Auth disabled: send the body untagged.
        return Some(body_len);
    };
    match proof {
        RequiredProof::None => return Some(body_len),
        RequiredProof::Tag | RequiredProof::NonceTag | RequiredProof::Fanout => {}
        // Unreachable from this node's own emitters, which only ever write a
        // form they can prove — but staging one would put an unprovable frame
        // on the wire, so it is refused here rather than trusted not to happen.
        RequiredProof::Drop => return None,
    }
    let trailer_len = proof.trailer_len();

    // Write the proof straight into the reserved trailer bytes (no scratch
    // buffer). The caller reserves [`MAX_TRAILER_LEN`] rather than the length
    // of the form this frame turned out to need — it cannot know that before
    // the sub-type is classified — so a buffer too short is a caller bug rather
    // than remote input, and is refused rather than indexed past.
    let Some(region) = buf.get_mut(..body_len + trailer_len) else {
        trace!(
            ?dst,
            body_len,
            trailer_len,
            buf_len = buf.len(),
            "drop: no room reserved for the auth trailer"
        );
        return None;
    };
    let (frame, trailer) = region.split_at_mut(body_len);
    // Exhaustive for the same reason as `strip_directed`'s verifier match: the
    // emit side must never quietly acquire a new proof form it does not
    // actually produce.
    let signed = match proof {
        RequiredProof::Fanout => auth.sign_fanout(frame, trailer),
        RequiredProof::Tag | RequiredProof::NonceTag => auth.tag_directed(dst, frame, trailer),
        // Both returned above.
        RequiredProof::None | RequiredProof::Drop => return None,
    };
    if signed.is_some() {
        Some(body_len + trailer_len)
    } else {
        // Auth on but we can't tag this directed frame (no verified key for dst
        // yet, or counter exhausted): the caller drops it rather than emit it in
        // the clear.
        //
        // `trace!`, not `warn!`: `dst` comes from routing state a remote peer
        // can influence, so a peer could otherwise drive this at frame rate and
        // flood the bounded log ring a probe-less board depends on
        // (CLAUDE.md's logging rules). The counter below is what makes the drop
        // visible instead — a `warn!` nobody can afford to leave on is not
        // observability.
        // The sub-type and `group_dst` separate the two causes this one counter
        // now absorbs: no verified key for `dst` yet (transient, an enrolling
        // peer) versus a directed sub-type staged against a group dst (a bug
        // here, never transient). `untaggable_drop_rate` alone cannot tell them
        // apart.
        trace!(
            ?dst,
            sub_type = ?buf.get(..body_len)
                .and_then(<[u8]>::first)
                .copied()
                .and_then(BatmanPacketType::from_u8),
            group_dst = dst.is_multicast(),
            "drop: untaggable directed frame"
        );
        router.record_untaggable_drop(now);
        None
    }
}

/// Collects the destination groups the engine split a multicast frame into, so
/// they can be **merged onto a fan-out medium** once the router is free to be
/// asked which interface reaches each next hop (design 17 §4.5).
///
/// The merge cannot happen inside `handle_rx`: resolving a next hop to an
/// interface needs the router, which is already borrowed for that call. So the
/// engine emits one group per next hop, this buffers them, and
/// [`flush_mcast_groups`] does the collapse afterwards.
///
/// Only the *metadata* is buffered — a next hop and its destination list per
/// group — never the payload. Every group from one multicast carries the same
/// encapsulated frame, still sitting in the received frame, so copying it once
/// per group would cost an embedded node kilobytes to say the same thing
/// several times.
///
/// A frame that is not a parseable multicast passes straight through: this sits
/// on the path every engine emission takes, and only multicast has groups to
/// merge.
struct McastCollector<'a, S: MeshSink> {
    sink: &'a mut S,
    groups: HVec<(Mac, HVec<Mac, MAX_MCAST_DESTS>), MAX_MCAST_DESTS>,
    /// The TTL the engine stamped on the frames it emitted (already
    /// decremented), carried so a merged frame is rebuilt with the same one.
    ttl: u8,
    /// A group that did not fit, so the caller can count what was lost rather
    /// than let it vanish.
    overflowed: bool,
}

impl<'a, S: MeshSink> McastCollector<'a, S> {
    fn new(sink: &'a mut S) -> Self {
        Self {
            sink,
            groups: HVec::new(),
            ttl: 0,
            overflowed: false,
        }
    }
}

impl<S: MeshSink> FrameSink for McastCollector<'_, S> {
    fn push(&mut self, frame: LinkFrameData<'_>) -> bool {
        let Some(view) = McastPacketView::parse(frame.payload) else {
            // Not a multicast: nothing to merge, so it goes straight out, and
            // the shell logs its own refusal if it cannot stage it.
            return self.sink.emit(OutgoingFrame {
                dst: frame.dst,
                protocol: frame.protocol,
                payload: frame.payload,
                egress: Egress::Auto,
            });
        };
        self.ttl = view.header.ttl;
        let mut dests: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        for d in view.dests {
            if dests.push(*d).is_err() {
                self.overflowed = true;
                return false;
            }
        }
        if self.groups.push((frame.dst, dests)).is_err() {
            self.overflowed = true;
            return false;
        }
        true
    }
}

/// The assembled link frame's header ahead of the payload: `[dst][src]` plus
/// the 2-byte protocol. What [`FanOut::max_frame_len`] counts on top of the
/// payload a link is handed.
const LINK_FRAME_HEADER_LEN: usize = 2 * core::mem::size_of::<Mac>() + 2;

/// Whether a merged multicast payload of `payload_len` bytes fits a link that
/// carries frames up to `max_frame_len`, once the link header and — on an
/// authenticated node — the signature trailer are added.
fn merged_frame_fits(
    payload_len: usize,
    authenticated: bool,
    encrypted: bool,
    max_frame_len: usize,
) -> bool {
    let trailer = if authenticated {
        wayfinder::auth::FANOUT_TRAILER_LEN
    } else {
        0
    };
    let overhead = if encrypted { linksec::OVERHEAD } else { 0 };
    LINK_FRAME_HEADER_LEN + payload_len + trailer + overhead <= max_frame_len
}

/// Emit the collected destination groups, collapsing onto a shared medium where
/// one transmission reaches every next hop in a group (design 17 §4.5).
///
/// Two next hops behind the same interface do not need two transmissions if
/// that interface reaches both in one, which is what `LinkT::fan_out` declares:
/// the count of destinations at which one send beats one directed copy each.
/// Below that count the directed copies are emitted individually — they are
/// cheaper *and* more precise, since they do not wake every other peer on the
/// medium.
///
/// A merged frame differs from the per-next-hop ones in three ways, all of them
/// following from there being one transmission for several recipients:
///
/// * its destination list is the **union** of the merged groups', so each
///   receiver finds itself in the list and everyone else ignores it;
/// * it is addressed to the medium's broadcast address, because there is no
///   single next hop to name; and
/// * it carries [`McastAuthForm::Signature`], because one transmission cannot
///   carry one pairwise tag per recipient, each derived from a different key.
///
/// Over-claiming a fan-out is a **correctness** bug rather than a missed
/// optimisation: a medium that says one send reaches every neighbour when it
/// does not will drop every destination but one. That is why the declaration is
/// the link's own and why it defaults to `None`.
// Same as `handle_mesh_frame`, which it is a continuation of.
#[allow(clippy::too_many_arguments)]
fn flush_mcast_groups<R: RouterOps>(
    router: &mut R,
    now: Duration,
    groups: &[(Mac, HVec<Mac, MAX_MCAST_DESTS>)],
    ttl: u8,
    inner: &[u8],
    fan_out: &[Option<FanOut>],
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    // Resolve each group's next hop to the interface that reaches it. Anything
    // other than one concrete interface cannot be collapsed: a merge is a claim
    // about one medium, so a destination the router would flood keeps its own
    // directed frame.
    let mut iface_of: HVec<Option<usize>, MAX_MCAST_DESTS> = HVec::new();
    for (next, _) in groups {
        let idx = match router.get_egress_interface(now, *next) {
            Some(EgressInterface::Interface(i)) => Some(i),
            _ => None,
        };
        let _ = iface_of.push(idx);
    }

    let mut merged: HVec<usize, MAX_MCAST_DESTS> = HVec::new();
    for i in 0..groups.len() {
        if merged.contains(&i) {
            continue;
        }
        let Some(idx) = iface_of[i] else { continue };
        let Some(FanOut {
            threshold,
            max_frame_len,
        }) = fan_out.get(idx).copied().flatten()
        else {
            continue;
        };
        // The merged frame goes out `Egress::Iface`, which `plan_dispatch`
        // deliberately does not re-gate. So the gate has to be consulted here,
        // or a link with `tx_data` off would transmit a *merged* multicast
        // while correctly suppressing an unmerged one — turning a link's
        // fan-out declaration into a silent override of its transmit policy.
        // Left unmerged instead, so the directed copies below take the
        // `Egress::Auto` path and are dropped by the gate with its own trace.
        // The same for the link's lowest class (design 72 §3.2): every group
        // carries the one `inner` frame, so they share its class.
        if !router.link_may_tx(
            idx,
            Some(BatmanPacketType::Mcast),
            TrafficClass::of_user_frame(inner),
        ) {
            trace!(
                iface = idx,
                "not collapsing onto a link that carries no data"
            );
            continue;
        }

        // Every group this interface carries that has not already merged —
        // and that is **terminal on this medium**: its one destination is the
        // next hop itself.
        //
        // That restriction is what makes a merged frame safe to not forward.
        // Merging discards the per-next-hop grouping (there is one list for the
        // whole audience), so a receiver that needed to forward could not tell
        // which of the remaining destinations were *its* to carry and which
        // were already delivered to a neighbour beside it. It would forward to
        // all of them, and every other receiver would do the same — a storm on
        // the very medium this exists to spare.
        //
        // A group whose destination sits *behind* its next hop therefore keeps
        // its own directed frame, where the next hop is unambiguous.
        let mut peers: HVec<usize, MAX_MCAST_DESTS> = HVec::new();
        for (j, slot) in iface_of.iter().enumerate() {
            let terminal = groups[j].1.len() == 1 && groups[j].1[0] == groups[j].0;
            if *slot == Some(idx) && terminal && !merged.contains(&j) {
                let _ = peers.push(j);
            }
        }
        if peers.len() < threshold.get() as usize {
            continue; // below the crossover: directed copies are cheaper
        }

        // The union cannot overflow while only terminal groups merge (each
        // contributes exactly one destination, and there are at most
        // `MAX_MCAST_DESTS` groups) — but that is a consequence of the
        // *forwarding-safety* restriction above, not a capacity argument, so
        // relaxing one would silently start eating destinations here. Abandon
        // the collapse rather than send a short list: the directed copies below
        // still carry everyone.
        let mut union: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let mut union_fits = true;
        for &j in peers.iter() {
            for d in groups[j].1.iter() {
                if union.push(*d).is_err() {
                    union_fits = false;
                }
            }
        }
        if !union_fits {
            trace!(iface = idx, "abandoning collapse: union past capacity");
            continue;
        }
        let Some(len) = write_mcast(ttl, McastAuthForm::Signature, &union, inner, tx_buffer) else {
            // Abandoned, not lost — `merged` has not been marked, so every one
            // of these groups still gets its directed copy below. Traced
            // because on a duty-cycled radio it means paying N transmissions
            // where the operator configured one.
            trace!(
                iface = idx,
                dests = union.len(),
                inner = inner.len(),
                "abandoning collapse: merged frame does not fit"
            );
            continue;
        };
        // The scratch buffer is not the link: a merged frame can fit the 2 KiB
        // buffer and still be refused by a 512-byte radio, and a refused merge
        // loses every group it covers. Abandoned rather than sent, so the
        // directed copies below go out instead — each of them smaller, and
        // each one the link was always going to be asked to carry.
        let encrypted = router.encryption().is_some();
        if !merged_frame_fits(len, router.auth().is_some(), encrypted, max_frame_len) {
            trace!(
                iface = idx,
                dests = union.len(),
                len,
                max_frame_len,
                "abandoning collapse: merged frame exceeds the link's cap"
            );
            continue;
        }
        trace!(
            iface = idx,
            groups = peers.len(),
            dests = union.len(),
            "collapsing multicast onto a fan-out medium"
        );
        // Marked merged **only if the sink took it**. The merged frame is the
        // largest this path produces — its list is the union of every group's —
        // so it is the one most likely to be refused by a `heapless` stage on
        // an embedded node. Marking first and emitting second would skip the
        // directed copies for groups whose merged frame never went anywhere,
        // losing every listener behind that medium.
        if sink.emit(OutgoingFrame {
            dst: Mac::BROADCAST,
            protocol: DEFAULT_BATMAN_ETHER_TYPE,
            payload: &tx_buffer[..len],
            egress: Egress::Iface(idx),
        }) {
            for j in peers {
                let _ = merged.push(j);
            }
        } else {
            trace!(
                iface = idx,
                groups = peers.len(),
                "collapse refused by the sink; falling back to directed copies"
            );
        }
    }

    // Whatever did not collapse goes out as its own directed frame.
    for (i, (next, dests)) in groups.iter().enumerate() {
        if merged.contains(&i) {
            continue;
        }
        let Some(len) = write_mcast(ttl, McastAuthForm::Tag, dests, inner, tx_buffer) else {
            // The engine counts and traces the identical failure when it
            // rebuilds a relay; this is the same loss one layer on, and every
            // destination in the group dies here. Never silent.
            router.record_mcast_group_drop(dests.len());
            trace!(
                ?next,
                dests = dests.len(),
                inner = inner.len(),
                buf = tx_buffer.len(),
                "drop: no room to rebuild a multicast destination group"
            );
            continue;
        };
        if !sink.emit(OutgoingFrame {
            dst: *next,
            protocol: DEFAULT_BATMAN_ETHER_TYPE,
            payload: &tx_buffer[..len],
            egress: Egress::Auto,
        }) {
            router.record_mcast_group_drop(dests.len());
            trace!(
                ?next,
                dests = dests.len(),
                "drop: sink refused a multicast group"
            );
        }
    }
}

/// Emit the OGM of `len` bytes in `tx_buffer`, which has just been emitted for
/// every link at once, again for each link it is too long for, made to fit
/// ([`fit_relayed_ogm`]). [`plan_dispatch`] keeps the first copy off
/// those links.
fn fit_reflood_to_capped_links<R: RouterOps>(
    router: &R,
    len: usize,
    fan_out: &[Option<FanOut>],
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    // Shortened in place, so one of two capped links may get the other's shorter
    // copy. Any copy can be used, and a node with two such links is rare.
    let mut short = len;
    for idx in 0..fan_out.len() {
        let limit = ogm_limit(fan_out, idx, usize::MAX);
        if len <= limit
            || !router.link_may_tx(idx, Some(BatmanPacketType::Ogm), Classified::CONTROL)
        {
            continue;
        }
        let Some(fitted) = fit_relayed_ogm(&mut tx_buffer[..short], limit) else {
            trace!(
                iface_idx = idx,
                len, limit, "drop: relayed ogm over link cap"
            );
            continue;
        };
        short = fitted;
        let _ = sink.emit(OutgoingFrame {
            dst: Mac::BROADCAST,
            protocol: DEFAULT_BATMAN_ETHER_TYPE,
            payload: &tx_buffer[..short],
            egress: Egress::Iface(idx),
        });
    }
}

/// Process one received link-layer frame, folding the carrier's physical-layer
/// `metrics` into the engine's link-quality table and planning any resulting
/// re-flood/forward (to `sink.emit`) and local delivery (to
/// `sink.deliver_local`).
// The receive arm's whole context: which interface, the frame and its
// radio metrics, the scratchpad, the media's fan-out declarations and the
// sink. Grouping them into a struct would name the same eight things one
// indirection further away, as `plan_dispatch` above already concluded.
#[allow(clippy::too_many_arguments)]
pub fn handle_mesh_frame<R: RouterOps>(
    now: Duration,
    router: &mut R,
    idx: usize,
    frame: &LinkFrame,
    metrics: LinkMetrics,
    tx_buffer: &mut [u8],
    fan_out: &[Option<FanOut>],
    sink: &mut impl MeshSink,
) {
    let Some(frame) = strip_directed(router, frame) else {
        return; // directed frame failed authentication
    };

    // The engine can emit several frames for one received frame — a multicast
    // splits into one destination group per next hop — so its extra output goes
    // to a sink rather than into `reply`, whose forward path below trims to the
    // *incoming* frame's length. That trim is right while a relay only
    // decrements a TTL and wrong the moment an outgoing frame is a different
    // size, which a shrinking destination list always is.
    let mut reflooded = None;
    let (groups, ttl, overflowed) = {
        let mut collector = McastCollector::new(sink);
        let rx =
            router.handle_frame_with_metrics(now, idx, frame, metrics, tx_buffer, &mut collector);
        trace!(
            forward = rx.forward.is_some(),
            deliver_local = rx.deliver_local.is_some(),
            "frame decoded"
        );
        if let Some(f) = rx.forward {
            if rx.pin_egress_iface.is_none()
                && f.payload.first() == Some(&BatmanPacketType::Ogm.as_u8())
            {
                reflooded = Some(f.payload.len());
            }
            // The single forwarded frame, unchanged in size from the one that
            // caused it; a staging refusal is the shell's to log.
            let _ = collector.sink.emit(OutgoingFrame {
                dst: f.dst,
                protocol: f.protocol,
                payload: f.payload,
                egress: match rx.pin_egress_iface {
                    // A next-hop proof response: link-local by construction, so
                    // it must return out exactly the interface its challenge
                    // arrived on rather than through routing state (see
                    // `RxOutcome`'s `pin_egress_iface` doc).
                    Some(pinned) => Egress::Iface(pinned),
                    // Everything else — a re-flood included, which goes back out
                    // the interface it arrived on too; see [`Egress::Auto`] for
                    // why there is no split-horizon here.
                    None => Egress::Auto,
                },
            });
        }
        if let Some(inner) = rx.deliver_local {
            collector.sink.deliver_local(inner);
        }
        (collector.groups, collector.ttl, collector.overflowed)
    };

    if let Some(len) = reflooded {
        fit_reflood_to_capped_links(router, len, fan_out, tx_buffer, sink);
    }

    if overflowed {
        // Never silent: losing a destination group without a trace is the
        // failure multi-destination multicast exists to remove.
        // `trace!` for the same reason as the engine's twin: this is reachable
        // from a received frame. Unreachable today (the collector's capacity is
        // `MAX_MCAST_DESTS` and the engine refuses longer lists up front), and
        // kept as a belt-and-braces record rather than an assertion.
        trace!("drop: multicast destination groups past the collector's capacity");
    }
    if groups.is_empty() {
        return;
    }

    // The encapsulated frame is read back out of the *received* frame rather
    // than copied once per group: every group carries the same one, and an
    // embedded node cannot spare a copy each.
    let Some(view) = McastPacketView::parse(&frame.payload) else {
        return;
    };
    // `view.inner` borrows the received frame, and `tx_buffer` is free again
    // now the router's borrow of it has ended, so the merged frames are built
    // there.
    flush_mcast_groups(
        router, now, &groups, ttl, view.inner, fan_out, tx_buffer, sink,
    );
}

/// The largest payload an OGM built in a `buffer`-byte buffer may have to fit
/// interface `idx`'s link.
fn ogm_limit(fan_out: &[Option<FanOut>], idx: usize, buffer: usize) -> usize {
    fan_out.get(idx).copied().flatten().map_or(buffer, |link| {
        link.max_frame_len
            .saturating_sub(LINK_FRAME_HEADER_LEN)
            .min(buffer)
    })
}

/// Warn about each link too small to carry this node's own OGMs, on which
/// [`poll_due_ogms`] stays silent. A cap is configuration, but the size of an
/// OGM goes with the groups the node has joined, so a shell calls this when it
/// knows its links and when those change. The embedded shell does not: a board's
/// caps are constants well above the floor, and the check costs it 370 B of
/// flash. Nor does the tick shell, whose caller sets the caps after
/// construction.
pub fn warn_undersized_links<R: RouterOps>(router: &R, fan_out: &[Option<FanOut>]) {
    for idx in 0..fan_out.len() {
        let limit = ogm_limit(fan_out, idx, usize::MAX);
        if limit < router.ogm_floor() {
            warn!(
                iface_idx = idx,
                limit,
                needed = router.ogm_floor(),
                "link frames are too small for this node's OGMs; it will not be heard there"
            );
        }
    }
}

/// Emit an OGM for each interface whose Trickle timer is due as of `now`
/// (advancing that timer), each addressed to its one interface via
/// [`Egress::Iface`].
///
/// Each is built to fit its link: `fan_out` has one entry per interface, and an
/// entry's frame size bounds what authentication may attach (design 45 §3.1).
/// An interface with no entry, or `None`, gets the whole `tx_buffer`. One whose
/// link cannot carry even the bare OGM emits nothing; [`warn_undersized_links`]
/// says so.
pub fn poll_due_ogms<R: RouterOps>(
    router: &mut R,
    now: Duration,
    fan_out: &[Option<FanOut>],
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    // Each emission advances exactly one interface's timer, so the set of due
    // interfaces shrinks every pass and the loop terminates.
    while let Some(idx) = router.due_interface(now) {
        // Own-OGM transmit gate: a link with `tx_ogm` off never emits this
        // node's OGMs.  Both drivers arm the Trickle timer on every interface
        // regardless of `tx_ogm` (so the features stay runtime-toggleable
        // without re-arming a timer), so this poll-time check is the actual
        // suppression: it skips the emission while `on_interface_emitted` below
        // still advances the timer unconditionally, so the due-set shrinks and
        // the loop terminates. What the node has heard still has to age.
        let limit = ogm_limit(fan_out, idx, tx_buffer.len());
        if !router.link_features(idx).tx_ogm {
            router.poll_silently(now);
        } else if limit < router.ogm_floor() {
            // The engine writes the bare OGM unchecked, so it must not be
            // asked for one.
            trace!(iface_idx = idx, limit, "drop: link cap below ogm floor");
            router.poll_silently(now);
        } else if let Some(f) = router.poll(now, idx, &mut tx_buffer[..limit]) {
            // Fire-and-forget: a refusal here is the shell's own staging
            // limit, which the shell logs. Only multicast has a fallback to
            // take, and it checks the return value where it matters.
            let _ = sink.emit(OutgoingFrame {
                dst: f.dst,
                protocol: f.protocol,
                payload: f.payload,
                egress: Egress::Iface(idx),
            });
        }
        router.on_interface_emitted(idx, now);
    }
}

/// Emit every re-flood and echo whose random wait is over (design 61), each out the one
/// interface it waited for. A re-flood too long for that interface's link, by
/// its entry in `fan_out`, is made to fit ([`fit_relayed_ogm`]).
///
/// Stops when `sink` has no room. What is left stays due, so a shell that folds
/// [`RouterOps::next_reflood_after`] into its sleep comes straight back for it.
pub fn poll_due_refloods<R: RouterOps>(
    router: &mut R,
    now: Duration,
    fan_out: &[Option<FanOut>],
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    // Each pass sends or drops one waiting re-flood, so the loop terminates.
    while sink.has_room()
        && let Some((idx, f)) = router.poll_reflood(now, tx_buffer)
    {
        // The frame is at the start of `tx_buffer`, where it can be changed.
        let (dst, protocol, len) = (f.dst, f.protocol, f.payload.len());
        let limit = ogm_limit(fan_out, idx, tx_buffer.len());
        let Some(len) = fit_relayed_ogm(&mut tx_buffer[..len], limit) else {
            trace!(
                iface_idx = idx,
                len, limit, "drop: relayed ogm over link cap"
            );
            continue;
        };
        // `poll_reflood` has consulted this link's `tx_ogm`. There is room, so
        // a refusal is a frame the shell cannot hold at any time, and it logs
        // that itself.
        let _ = sink.emit(OutgoingFrame {
            dst,
            protocol,
            payload: &tx_buffer[..len],
            egress: Egress::Iface(idx),
        });
    }
}

/// Emit a keep-alive heartbeat for each interface whose fixed-cadence timer
/// is due as of `now` (advancing that timer), each addressed to its one
/// interface via [`Egress::Iface`]. Unlike [`poll_due_ogms`] there is no
/// poll-time feature check to make: an interface's keep-alive timer only
/// exists (is `Some`) once `configure_interface_keepalive` armed it from that
/// link's `tx_keepalive` config, so "due" already implies "opted in."
pub fn poll_due_keepalives<R: RouterOps>(
    router: &mut R,
    now: Duration,
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    // Each emission advances exactly one interface's timer, so the set of due
    // interfaces shrinks every pass and the loop terminates.
    while let Some(idx) = router.due_keepalive_interface(now) {
        if let Some(f) = router.poll_keepalive(tx_buffer) {
            // Fire-and-forget: a refusal here is the shell's own staging
            // limit, which the shell logs. Only multicast has a fallback to
            // take, and it checks the return value where it matters.
            let _ = sink.emit(OutgoingFrame {
                dst: f.dst,
                protocol: f.protocol,
                payload: f.payload,
                egress: Egress::Iface(idx),
            });
        }
        router.on_keepalive_emitted(idx, now);
    }
}

/// Emit a next-hop proof challenge to each neighbor still awaiting one,
/// addressed to that neighbor.
///
/// A challenge goes out only for a candidate whose proof is missing, lapsed or
/// due for renewal, and the router spaces retries per neighbor, so an
/// unanswered candidate costs one frame per backoff step rather than one per
/// tick.
///
/// **This is not silent in the steady state.** Renewal falls due after one
/// `seed_interval()` while a proof only lapses after `MAX_MISSED_PROOFS` of
/// them — the gap is the margin the round trip gets — so a fully proven mesh
/// still re-challenges every path neighbor about once per interval, times the
/// interface count below. Budget duty cycle against that, not against zero.
///
/// A candidate that is *not* answering is louder than that at first and no
/// louder in the end: the retry starts at `i_min` and doubles, capping at
/// `seed_interval()`. That shape is deliberate. A node's first challenge to a
/// neighbor races the lazy certificate exchange and is routinely dropped by a
/// peer that does not hold this node's certificate yet, and charging a full
/// `i_max` for that lost frame left a settled mesh unable to route for over
/// two minutes. The handful of extra frames a doubling retry spends are
/// bounded by the cap, which is the rate the duty-cycle budget in
/// `docs/design/implemented/09-mesh-auth-gaps.md` was written against.
///
/// Emitted on the node's fastest links, then on **every** link once one has gone
/// unanswered (`challenge_covers`, design 52 §4), and never on the router's
/// metric-chosen one, which is the security-relevant part. `get_egress_interface` resolves through
/// the link-quality table, and that table is written on frame *receipt* —
/// before any authentication verdict — so an attacker spoofing a member's
/// source address can make its own link look like the way to reach that member
/// and collect the challenge itself. It could not answer, but it would not need
/// to: the proof would simply never renew and the victim would lose a route it
/// should have kept. Letting the attacker choose where the challenge goes hands
/// it a denial of service, so the challenge does not ask: the choice rests on
/// this node's configuration and on the neighbor's silence. A challenge is a
/// couple of dozen bytes and rare, which is what makes the fan-out affordable.
pub fn poll_due_challenges<R: RouterAuthOps>(
    router: &mut R,
    now: Duration,
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    let ifaces = router.num_interfaces();
    // Each call marks its target challenged, so the candidate set shrinks every
    // pass and the loop terminates.
    while let Some((dst, f)) = router.poll_challenge(now, tx_buffer) {
        trace!(?dst, ifaces, "emitting next-hop challenge");
        for idx in 0..ifaces {
            // `Egress::Iface` is not re-gated by `plan_dispatch` (the OGM path
            // already consulted `tx_ogm` before staging), so the per-link
            // transmit gate has to be consulted here or not at all;
            // `challenge_covers` includes it.
            if !router.challenge_covers(dst, idx) {
                trace!(iface_idx = idx, "challenge not sent on this link");
                continue;
            }
            // Fire-and-forget: a refusal here is the shell's own staging
            // limit, which the shell logs. Only multicast has a fallback to
            // take, and it checks the return value where it matters.
            let _ = sink.emit(OutgoingFrame {
                dst: f.dst,
                protocol: f.protocol,
                payload: f.payload,
                egress: Egress::Iface(idx),
            });
        }
    }
}

/// Emit the reachability probe the running ping session has due at `now`, if
/// any, letting the router resolve its egress ([`Egress::Auto`]).
///
/// **One probe per call, not a loop.** The other `poll_due_*` functions here
/// loop until their router runs out of work; this one deliberately does not.
/// A probe's cadence *is* the measurement — a shell that slept through three
/// intervals and then emitted three back-to-back probes would be timing its own
/// burst rather than the path, and on a duty-cycle-limited radio it would spend
/// the airtime budget the session exists to measure. The router paces from
/// `now` for the same reason; see
/// [`CentralRouter::poll_ping`](wayfinder::CentralRouter::poll_ping).
///
/// [`Egress::Auto`] rather than the per-interface fan-out
/// [`poll_due_challenges`] uses: a probe is addressed to one next hop and
/// exists to measure the path the router would actually pick, so asking the
/// router to pick it is the point. That also means `plan_dispatch` applies the
/// `tx_data` gate on the way out, which is where a probe's transmit gate is
/// consulted.
pub fn poll_due_pings<R: RouterOps>(
    router: &mut R,
    now: Duration,
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    if let Some(f) = router.poll_ping(now, tx_buffer) {
        trace!(dst = ?f.dst, "emitting reachability probe");
        // Fire-and-forget: a refusal here is the shell's own staging
        // limit, which the shell logs. Only multicast has a fallback to
        // take, and it checks the return value where it matters.
        let _ = sink.emit(OutgoingFrame {
            dst: f.dst,
            protocol: f.protocol,
            payload: f.payload,
            egress: Egress::Auto,
        });
    }
}

/// Emit every delivery report this node owes at `now` (design 46), letting the
/// router resolve each one's egress ([`Egress::Auto`]).
///
/// Loops, unlike [`poll_due_pings`]: each report answers a different source,
/// and the router hands each out once.
pub fn poll_due_deliveries<R: RouterOps>(
    router: &mut R,
    now: Duration,
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    while let Some(f) = router.poll_delivery(now, tx_buffer) {
        trace!(dst = ?f.dst, "emitting delivery report");
        // A report the shell cannot stage is lost, like one lost on the air.
        let _ = sink.emit(OutgoingFrame {
            dst: f.dst,
            protocol: f.protocol,
            payload: f.payload,
            egress: Egress::Auto,
        });
    }
}

/// Emit the membership-certificate renewal this node has due at `now`, if any,
/// letting the router resolve its egress ([`Egress::Auto`]).
///
/// **One per call, not a loop**, for the reason [`poll_due_pings`] gives: a
/// shell that slept through several intervals must not wake and put three
/// copies of the same question on a duty-cycled radio. The router paces from
/// `now` and advances its deadline whatever it decides, so this cannot leave a
/// sleeping shell spinning on a deadline it can never discharge.
///
/// [`Egress::Auto`] rather than the per-interface fan-out
/// [`poll_due_challenges`] uses: the request is addressed to one next hop and
/// exists to reach one node, so asking the router which link that is, is the
/// point. `plan_dispatch` then applies the `tx_data` gate on the way out, and
/// tags the frame — a renewal is a directed sub-type, unlike the cert-control
/// pair it is otherwise cut from.
///
/// **Not every shell calls this.** A host node renews over its management API
/// against the provider address its enrollment recorded, which is a better
/// channel where a socket exists; this path is for the node that has none. See
/// `docs/design/implemented/24-embedded-certificate-renewal.md` §3.
pub fn poll_due_renewal<R: RouterAuthOps>(
    router: &mut R,
    now: Duration,
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    if let Some(f) = router.poll_renewal(now, tx_buffer) {
        trace!(dst = ?f.dst, "emitting a certificate renewal request");
        // Fire-and-forget: a refusal here is the shell's own staging limit,
        // which the shell logs.
        let _ = sink.emit(OutgoingFrame {
            dst: f.dst,
            protocol: f.protocol,
            payload: f.payload,
            egress: Egress::Auto,
        });
    }
}

/// Whether `payload` of a `protocol` frame carries a user's data, which is what
/// hop-by-hop encryption covers (design 70 §3.1, §3.3). Routing messages, and
/// the node's own control exchanges, stay readable.
fn carries_user_data(protocol: u16, payload: &[u8]) -> bool {
    protocol == DEFAULT_BATMAN_ETHER_TYPE
        && matches!(
            payload.first().copied().and_then(BatmanPacketType::from_u8),
            Some(
                BatmanPacketType::Bcast
                    | BatmanPacketType::Mcast
                    | BatmanPacketType::Unicast
                    | BatmanPacketType::UnicastTracked
                    | BatmanPacketType::UnicastTrackedOpen
            )
        )
}

/// The largest frame link `idx` carries, as the key exchange needs it.
fn max_frame(fan_out: &[Option<FanOut>], idx: usize) -> usize {
    ogm_limit(fan_out, idx, MAX_LINK_FRAME_LEN - LINK_FRAME_HEADER_LEN) + LINK_FRAME_HEADER_LEN
}

/// The one ingress path: [`handle_mesh_frame`] behind hop-by-hop encryption.
///
/// With encryption off it is [`handle_mesh_frame`]. With it on, a sealed frame
/// is opened into `rx_scratch` and handled as the frame inside, a key message
/// is consumed (any answer is staged back out `idx`), and plain user data the
/// mode does not admit is dropped. Every shell receives through this;
/// [`handle_mesh_frame`] alone enforces nothing.
#[allow(clippy::too_many_arguments)]
pub fn receive_frame<R: RouterOps>(
    now: Duration,
    router: &mut R,
    idx: usize,
    frame: &LinkFrame,
    metrics: LinkMetrics,
    rx_scratch: &mut [u8],
    tx_buffer: &mut [u8],
    fan_out: &[Option<FanOut>],
    sink: &mut impl MeshSink,
) {
    if router.encryption().is_none() {
        handle_mesh_frame(now, router, idx, frame, metrics, tx_buffer, fan_out, sink);
        return;
    }
    let (dst, src, protocol) = (frame.dst, frame.src, frame.protocol.get());
    if protocol != linksec::PROTOCOL {
        if carries_user_data(protocol, &frame.payload) {
            if !router.accepts_plain(src) {
                trace!(?src, "drop: plain user data");
                router.record_encryption_refusal(idx);
                router.record_rx(idx, LINK_FRAME_HEADER_LEN + frame.payload.len(), now);
                return;
            }
            router.record_plain_accepted(idx);
        }
        handle_mesh_frame(now, router, idx, frame, metrics, tx_buffer, fan_out, sink);
        return;
    }

    // The frame inside is rebuilt in place: the plaintext starts where its
    // protocol field goes, after the two addresses.
    const ADDRESSES: usize = LINK_FRAME_HEADER_LEN - 2;
    let opened = (dst.is_multicast() || dst == router.self_ident())
        .then(|| rx_scratch.get_mut(ADDRESSES..))
        .flatten()
        .and_then(|scratch| {
            let mut send = |to: Mac, body: &[u8]| {
                // A key message the sink refuses is asked for again by the
                // next frame under that key.
                let _ = sink.emit(OutgoingFrame {
                    dst: to,
                    protocol: linksec::PROTOCOL,
                    payload: body,
                    egress: Egress::Iface(idx),
                });
            };
            router.open_hop(
                now,
                idx,
                max_frame(fan_out, idx),
                dst,
                src,
                &frame.payload,
                scratch,
                &mut send,
            )
        })
        // Design 27 inside design 27, which no node sends.
        .filter(|opened| opened.inner_proto != linksec::PROTOCOL)
        .map(|opened| opened.payload.len());

    let opened = opened.and_then(|len| {
        let addresses = rx_scratch.first_chunk_mut::<ADDRESSES>()?;
        addresses[..size_of::<Mac>()].copy_from_slice(dst.as_bytes());
        addresses[size_of::<Mac>()..].copy_from_slice(src.as_bytes());
        LinkFrame::ref_from_bytes(rx_scratch.get(..LINK_FRAME_HEADER_LEN + len)?).ok()
    });
    match opened {
        Some(inner) => {
            handle_mesh_frame(now, router, idx, inner, metrics, tx_buffer, fan_out, sink);
        }
        None => router.record_rx(idx, LINK_FRAME_HEADER_LEN + frame.payload.len(), now),
    }
}

/// The one egress path after [`plan_dispatch`]: what to put on interface `idx`
/// for a planned frame, as `(protocol, body)`. Called once for each target,
/// since each interface has its own key and counter.
///
/// Routing messages, and everything with encryption off, come back unchanged.
/// User data comes back sealed in `out`, or `None` if it cannot be, and is then
/// not sent at all.
#[allow(clippy::too_many_arguments)]
pub fn protect_for<'a, R: RouterOps>(
    router: &mut R,
    idx: usize,
    dst: Mac,
    protocol: u16,
    payload: &'a [u8],
    fan_out: &[Option<FanOut>],
    out: &'a mut [u8],
) -> Option<(u16, &'a [u8])> {
    if router.encryption().is_none() || !carries_user_data(protocol, payload) {
        return Some((protocol, payload));
    }
    let Some(len) = router.seal_hop(idx, max_frame(fan_out, idx), dst, protocol, payload, out)
    else {
        trace!(?dst, iface = idx, "drop: user data that cannot be sealed");
        router.record_encryption_refusal(idx);
        return None;
    };
    Some((linksec::PROTOCOL, out.get(..len)?))
}

/// Whether [`protect_for`]'s frame for interface `idx` must be followed by the
/// same `(protocol, payload)` unsealed: `check` mode, for a neighbour that does
/// not encrypt yet. A shell asks once for each target, after sending the sealed
/// frame.
pub fn plain_copy_due<R: RouterOps>(
    router: &mut R,
    idx: usize,
    dst: Mac,
    protocol: u16,
    payload: &[u8],
) -> bool {
    router.encryption().is_some()
        && carries_user_data(protocol, payload)
        && router.plain_copy_due(idx, dst)
}

/// Plan one mesh link's `recv` outcome into `sink`: a received frame, or a drop
/// on error.
///
/// The receive arm of every shell's event loop. A link error is **transient by
/// contract** — a reconnecting transport surfaces `Io` until a later call
/// succeeds — so it costs this iteration nothing but a log line, never the
/// loop.
///
/// That log is `trace!`, not `warn!`: a noisy or jammed radio can fail every
/// `recv`, and this is a per-frame path reachable by ambient conditions. On a
/// board with no debug probe the bounded `GetLogs` ring is the only way to see
/// anything at all, and a `warn!` here would evict everything else in it.
#[allow(clippy::too_many_arguments)]
pub fn handle_link_result<R: RouterOps>(
    now: Duration,
    router: &mut R,
    idx: usize,
    result: Result<Received<'_>, LinkError>,
    rx_scratch: &mut [u8],
    tx_buffer: &mut [u8],
    fan_out: &[Option<FanOut>],
    sink: &mut impl MeshSink,
) {
    match result {
        Ok(received) => {
            trace!(iface = idx, "rx frame from interface");
            receive_frame(
                now,
                router,
                idx,
                received.frame,
                received.metrics,
                rx_scratch,
                tx_buffer,
                fan_out,
                sink,
            );
        }
        // The sender's fault, and the sender can be anyone in range — see
        // `LinkError::MalformedFrame`. No alarm, or a stranger could keep
        // this interface's `LinkErrors` row latched indefinitely.
        Err(LinkError::MalformedFrame) => {
            trace!(iface = idx, "drop: malformed frame");
        }
        Err(e) => {
            trace!(iface = idx, error = ?e, "drop: link recv error");
            // One row per interface, however many errors it produces. `Info`
            // rather than `Warning` because a single failed receive is usually
            // transient — an ICMP unreachable behind a UDP carrier, a radio
            // mid-reset — and the row's `count` is what distinguishes that from
            // a link that has genuinely stopped working.
            //
            // Escalating on persistence would be better still, and needs a
            // per-interface consecutive-error counter this function has nowhere
            // to keep: it is deliberately stateless, and the router is the only
            // state a shell hands it. Left as the natural follow-up rather than
            // smuggled in as a `static`.
            alarm!(
                Severity::Info,
                AlarmKind::LinkErrors,
                Subject::Interface(idx as u8),
                "{:?}",
                e
            );
        }
    }
}

/// Record what became of one frame handed to link `idx`: the bytes it sent, or
/// why it sent none.
///
/// Every shell calls this once per send, so the counts and alarms behind it
/// mean the same thing on a board and on a host. A failure costs the frame and
/// nothing else.
///
/// The log stays at `trace!`: a busy medium is something any transmitter in
/// range can cause, and the alarm already logs once when the condition starts.
pub fn note_send_result<R: RouterOps>(
    router: &mut R,
    idx: usize,
    result: Result<usize, LinkError>,
    now: Duration,
) {
    match result {
        Ok(sent) => router.record_tx(idx, sent, now),
        // No radio in this slot: expected on a board whose link array is sized
        // for hardware it may not have. Recording it would publish an interface
        // that isn't there.
        Err(LinkError::NotPresent) => trace!(iface = idx, "drop: no radio on this link"),
        // Reachable from ambient RF: any neighbour transmitting, or a
        // co-channel Wi-Fi AP, makes the channel busy. So one is not worth a
        // word, and only a lasting shortage is.
        Err(LinkError::MediumBusy) => {
            trace!(iface = idx, "drop: medium busy");
            if router.record_tx_drop(idx, TxDrop::Busy, now) {
                report_overload(Subject::Interface(idx as u8), "medium busy");
            }
        }
        Err(error) => {
            trace!(iface = idx, ?error, "drop: link send failed");
            let persistent = router.record_tx_drop(idx, TxDrop::Failed, now);
            report_send_error(idx, &error, persistent);
        }
    }
}

/// Raise the alarm that this node has more to send than it can.
#[cold]
#[inline(never)]
fn report_overload(subject: Subject, reason: &'static str) {
    alarm!(
        Severity::Warning,
        AlarmKind::Overloaded,
        subject,
        "{}",
        reason
    );
}

/// Raise the alarm that interface `idx` failed to send, as a warning once that
/// is `persistent`.
#[cold]
#[inline(never)]
fn report_send_error(idx: usize, error: &LinkError, persistent: bool) {
    let severity = if persistent {
        Severity::Warning
    } else {
        Severity::Info
    };
    alarm!(
        severity,
        AlarmKind::LinkErrors,
        Subject::Interface(idx as u8),
        "send: {:?}",
        error
    );
}

/// Record how one pass of a shell with a fixed outgoing buffer went: the frames
/// it `accepted`, and those it `refused` because the buffer was full.
pub fn note_staging<R: RouterOps>(router: &mut R, accepted: usize, refused: usize) {
    if router.record_staged(accepted, refused) {
        report_overload(Subject::None, "outgoing buffer full");
    }
}

/// Plan the periodic work into `sink` — OGMs and keep-alives on their
/// independent schedules, plus any next-hop proof, reachability probe or
/// delivery report that has fallen due.
///
/// The timer arm of every shell's event loop, which sleeps until whichever
/// schedule fires first and so must service them all on waking. The third
/// keeps no timer of its own — [`poll_due_challenges`] re-derives its candidate
/// set from current routing and proof state on every call — but it does have a
/// *deadline*, and a shell that sleeps must fold
/// [`RouterAuthOps::next_challenge_after`] into the same `min` as the OGM and
/// keep-alive ones. Leaving it out is what welds proof to the OGM schedule: a
/// newly discovered originator then waits for the next Trickle deadline, up to
/// a full `i_max` on a settled mesh, carrying no traffic until it arrives.
/// Callers that need to drive one in isolation (deterministic stepping in
/// tests) call [`poll_due_ogms`], [`poll_due_keepalives`] and
/// [`poll_due_challenges`] directly.
///
/// A running ping session is a fourth deadline with the same requirement:
/// [`RouterOps::next_ping_after`] must be in that `min` too, or probes go out
/// on whatever cadence the mesh's other traffic happens to wake the loop at —
/// which on a settled mesh is minutes, so every probe would time out and a
/// working path would read as totally lossy.
///
/// Delivery reports are a fifth, [`RouterOps::next_delivery_after`]: one sent
/// late reaches a source that has already judged its frames lost.
///
/// So are waiting re-floods and echoes, a sixth: [`RouterOps::next_reflood_after`]. They go
/// last, because on a board with few staging slots they can wait for the next
/// pass and the others cannot.
///
/// Certificate renewal is **deliberately not here**, and that is a safety
/// property rather than an omission. A renewal has to be made *durable* by the
/// shell — the `no_std` core can change the credential it runs under, it cannot
/// write flash — and a shell that renews without persisting is strictly worse
/// than one that does not renew: the node installs a certificate, its counters
/// report success, and it comes back at the next reset on the one that has
/// lapsed. Bundling renewal in here would arm it for every caller of this
/// function, including the embedded `run()` loop, which has no store at all.
///
/// So [`poll_due_renewal`] is called explicitly, by the shells that can finish
/// the job, and folding `CentralRouter::next_renewal_after` into the sleep is
/// their business too.
///
/// [`RouterAuthOps::next_challenge_after`]: wayfinder::router_ops::RouterAuthOps::next_challenge_after
/// [`RouterOps::next_ping_after`]: wayfinder::router_ops::RouterOps::next_ping_after
/// [`RouterOps::next_delivery_after`]: wayfinder::router_ops::RouterOps::next_delivery_after
pub fn poll_due_all<R: RouterAuthOps>(
    router: &mut R,
    now: Duration,
    fan_out: &[Option<FanOut>],
    tx_buffer: &mut [u8],
    sink: &mut impl MeshSink,
) {
    trace!("polling OGMs, keep-alives, next-hop challenges and probes");
    poll_due_ogms(router, now, fan_out, tx_buffer, sink);
    poll_due_keepalives(router, now, tx_buffer, sink);
    poll_due_challenges(router, now, tx_buffer, sink);
    poll_due_pings(router, now, tx_buffer, sink);
    poll_due_deliveries(router, now, tx_buffer, sink);
    poll_due_refloods(router, now, fan_out, tx_buffer, sink);
}

/// A set of mesh-interface indices, as a bitmask.
///
/// A bitmask rather than a collection because this is `no_std` and
/// allocation-free, and the answer must outlive the `&mut` borrow of the router
/// that produced it — a borrowing iterator would keep the router locked exactly
/// while the caller needs it to record the transmit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InterfaceSet(u32);

impl InterfaceSet {
    /// The number of interfaces this set can represent.
    ///
    /// Named `CAPACITY` rather than `MAX_INTERFACES` on purpose: `wayfinder`
    /// already exports a `MAX_INTERFACES` (the router's default interface-table
    /// size, 8), and two same-named constants a factor of four apart is a trap.
    /// This one is a property of the bitmask, not of any capacity profile.
    pub const CAPACITY: usize = u32::BITS as usize;

    /// Add `idx` to the set. Indices `>= CAPACITY` are ignored rather than
    /// aliasing onto a low bit — unreachable, per `INTERFACE_SET_FITS_ROUTER`.
    fn insert(&mut self, idx: usize) {
        if idx < Self::CAPACITY {
            self.0 |= 1 << idx;
        }
    }

    /// Whether interface `idx` is in the set.
    pub fn contains(self, idx: usize) -> bool {
        idx < Self::CAPACITY && self.0 & (1 << idx) != 0
    }

    /// Whether the set is empty — nothing to transmit (no route, or every
    /// candidate link gated off).
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The interface indices in the set, ascending.
    pub fn iter(self) -> impl Iterator<Item = usize> {
        let mut bits = self.0;
        core::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let idx = bits.trailing_zeros() as usize;
            bits &= bits - 1; // clear the lowest set bit
            Some(idx)
        })
    }
}

/// A capacity profile must never track more interfaces than an [`InterfaceSet`]
/// can represent, or the high interfaces would be planned and then silently
/// dropped from every fan-out — a node mute on a link it believes is up.
///
/// Checked at compile time against the default profile, in the same spirit as
/// `wayfinder-embedded-driver`'s `N <= R::INTERFACES`. A profile is free to
/// shrink; this catches a future one that grows past the bitmask.
const INTERFACE_SET_FITS_ROUTER: () = assert!(
    wayfinder::MAX_INTERFACES <= InterfaceSet::CAPACITY,
    "InterfaceSet cannot represent every interface the router tracks"
);

/// One planned frame's transmit decision: the bytes to put on the wire, and the
/// interfaces to put them on.
///
/// Constructed only by [`plan_dispatch`] — the fields are private because every
/// invariant here is something that function establishes: the payload is
/// authenticated (or legitimately needs no tag); every target is an interface
/// the driver actually holds (`< num_interfaces`), which is what lets a caller
/// index its own link array with one; and any target the *router* chose has
/// passed that link's transmit gate. An explicit [`Egress::Iface`] is passed
/// through ungated by design — see [`plan_dispatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchPlan<'a> {
    payload: &'a [u8],
    targets: InterfaceSet,
}

impl<'a> DispatchPlan<'a> {
    /// The exact bytes to transmit: the frame body, plus the pairwise auth
    /// trailer when one was written into it.
    ///
    /// A borrowed slice rather than a length, so a caller cannot pair it with
    /// the wrong buffer or forget to apply it.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The interfaces to transmit on. Empty means "nothing to send" (no route,
    /// or every candidate link gated off) — as opposed to a `None` plan, which
    /// means "drop this frame".
    pub fn targets(&self) -> InterfaceSet {
        self.targets
    }
}

/// Decide how to put one planned frame on the wire: authenticate it, then
/// resolve which interfaces carry it.
///
/// This is the whole transmit-side decision every driver shell shares — the
/// tokio host loop, the embedded loop, and the synchronous tick loop. Only the
/// I/O differs between them, so they each drive this and then transmit
/// [`payload`](DispatchPlan::payload) on every interface in
/// [`targets`](DispatchPlan::targets).
///
/// `buf` holds the frame body in `buf[..body_len]` and **must** reserve at
/// least [`DIRECTED_TRAILER_LEN`] spare bytes after it for a tag to be written
/// into; the caller owns the buffer, so making that room is its concern.
/// `fan_out` has one entry per mesh interface the *driver* actually holds, so
/// its length bounds the fan-out independently of the router's capacity. An
/// entry's frame size also bounds tracked data (design 46 §4.1): sent and then
/// refused by the link, it would read as lost by a neighbour that never saw it.
///
/// Returns `None` when the frame must be **dropped**: auth is on but this
/// directed frame cannot be tagged, and emitting it in the clear would leak an
/// unauthenticated frame onto the mesh.
///
/// [`DIRECTED_TRAILER_LEN`]: wayfinder::auth::DIRECTED_TRAILER_LEN
#[allow(clippy::too_many_arguments)]
pub fn plan_dispatch<'a, R: RouterOps>(
    router: &mut R,
    now: Duration,
    dst: Mac,
    protocol: u16,
    egress: Egress,
    body_len: usize,
    buf: &'a mut [u8],
    fan_out: &[Option<FanOut>],
) -> Option<DispatchPlan<'a>> {
    let () = INTERFACE_SET_FITS_ROUTER;
    let num_interfaces = fan_out.len();
    let Some(send_len) = tag_directed_into(router, now, dst, protocol, body_len, buf) else {
        router.void_tracked(&buf[..body_len]);
        return None;
    };

    // The BATMAN sub-type of this outgoing frame (its leading payload byte),
    // used to consult each candidate interface's per-link transmit gates
    // (`link_may_tx`). Only meaningful for BATMAN frames; other protocols are
    // never gated (`None` ⇒ always permitted).  Read from the *body*, not the
    // whole buffer: `buf` still carries the reserved trailer past `body_len`.
    let pkt_type = (protocol == DEFAULT_BATMAN_ETHER_TYPE)
        .then(|| buf.get(..body_len).and_then(<[u8]>::first).copied())
        .flatten()
        .and_then(BatmanPacketType::from_u8);
    // Its class, for each link's lowest class (design 72 §3.2). Not a BATMAN
    // frame: never gated, as `pkt_type` `None` is not.
    let class = if pkt_type.is_some() {
        router.classify(&buf[..body_len])
    } else {
        Classified::CONTROL
    };

    let mut targets = InterfaceSet::default();
    match egress {
        // A per-link OGM goes out exactly one interface, on that link's own
        // adaptive schedule. Deliberately *not* re-gated: `poll_due_ogms`
        // already consulted this link's `tx_ogm` before emitting.  Still bounded
        // by the driver's link count, so a plan never names an interface the
        // caller doesn't have.
        Egress::Iface(idx) if idx < num_interfaces => targets.insert(idx),
        Egress::Iface(idx) => {
            trace!(
                iface_idx = idx,
                num_interfaces, "drop: egress interface beyond the driver's links"
            );
        }
        // Otherwise let the router's metric-driven egress choice decide.
        Egress::Auto => match router.get_egress_interface(now, dst) {
            Some(EgressInterface::All) => {
                // Refusals are recorded after the loop, so not `gate_tx`: a `&mut` call inside it
                // keeps the router's gate reads from being hoisted, which cost
                // a flood a nanosecond a link (`tx/broadcast` bench).
                let mut gated = InterfaceSet::default();
                for (idx, link) in fan_out.iter().enumerate() {
                    // Per-link transmit gate: skip a link that does not send
                    // this traffic class (an OGM re-flood onto a `tx_ogm`-off
                    // link, or any broadcast onto a listen-only link).
                    if !router.link_may_tx(idx, pkt_type, class) {
                        gated.insert(idx);
                        trace!(iface_idx = idx, "drop: tx gate disabled on this link");
                        continue;
                    }
                    // A re-flood too long for this link was emitted again for
                    // it alone (`fit_reflood_to_capped_links`).
                    if pkt_type == Some(BatmanPacketType::Ogm)
                        && link.is_some_and(|link| {
                            LINK_FRAME_HEADER_LEN + send_len > link.max_frame_len
                        })
                    {
                        continue;
                    }
                    targets.insert(idx);
                }
                for idx in gated.iter() {
                    router.record_gated(idx, pkt_type, class);
                }
            }
            Some(EgressInterface::Interface(idx)) if idx < num_interfaces => {
                // Per-link transmit gate: a unicast/mcast toward a route out a
                // `tx_data`-off link is dropped rather than forwarded.
                if router.link_may_tx(idx, pkt_type, class) {
                    targets.insert(idx);
                } else {
                    router.record_gated(idx, pkt_type, class);
                    trace!(iface_idx = idx, "drop: tx gate disabled on egress link");
                }
            }
            Some(EgressInterface::Interface(idx)) => {
                trace!(
                    iface_idx = idx,
                    num_interfaces, "drop: egress interface beyond the driver's links"
                );
            }
            // No route to `dst`. Traced because otherwise a unicast to an
            // unknown destination vanishes with no record anywhere on the path —
            // the frame is planned, then simply never sent.
            None => trace!(?dst, "drop: no route to destination"),
        },
    }

    if matches!(
        pkt_type,
        Some(BatmanPacketType::UnicastTracked | BatmanPacketType::UnicastTrackedOpen)
    ) {
        if targets.iter().any(|idx| {
            fan_out[idx].is_some_and(|link| LINK_FRAME_HEADER_LEN + send_len > link.max_frame_len)
        }) {
            trace!(send_len, "drop: tracked data over its link's frame size");
            targets = InterfaceSet::default();
        }
        // It took a number, and its neighbour must not be charged for it.
        if targets.is_empty() {
            router.void_tracked(&buf[..body_len]);
        }
    }

    // Design 36 §4.2: a pairwise-tagged frame counts as sent toward its next
    // hop only once it has somewhere to go, so this sits after the tracked
    // frame-size drop above. Counting at tagging time would
    // charge the neighbour for a frame this node dropped on its own transmit
    // gate or for want of a route. Only a frame that carries a trailer can
    // count, so the one comparison below is all an untagged frame (auth off,
    // or an exempt sub-type) pays; the helper decides the rest.
    if send_len != body_len && !targets.is_empty() {
        note_directed_sent(router, dst, protocol, &buf[..body_len]);
    }

    Some(DispatchPlan {
        payload: &buf[..send_len],
        targets,
    })
}

/// Count one committed pairwise-tagged frame toward next hop `dst` in design
/// 36's delivery ledger, given the frame's `protocol` and untagged `body`.
///
/// Only the `Tag` form counts. `NonceTag` (a proof response) and `Fanout`
/// (one transmission, several audiences) are left out, as the receiving side
/// leaves them out of `accepted`, so the form is re-read from the body here.
/// Of the tagged frames the ledger counts only those carrying data, which it
/// decides itself, by one rule for both ends.
///
/// Kept out of line on purpose. Inlined, the ledger's table scans made
/// `plan_dispatch` large enough that the compiler stopped inlining its egress
/// lookup: `tx/unicast_resolved` slowed by about 17 ns (+35%) against `main`.
/// The proof form is re-read here rather than returned by
/// `tag_directed_into` only to keep that function's signature as on `main`;
/// it is not a measured cost. The `host/unicast_forward` slowdown this ledger
/// brings follows the router's size, not this code (wf-ljt8). As it stands, a
/// frame that reaches no call here pays one length comparison.
#[inline(never)]
fn note_directed_sent<R: RouterOps>(router: &mut R, dst: Mac, protocol: u16, body: &[u8]) {
    if protocol != DEFAULT_BATMAN_ETHER_TYPE || required_proof(body) != RequiredProof::Tag {
        return;
    }
    if let Some(auth) = router.auth_mut() {
        auth.note_directed_sent(dst, body);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;
    use wayfinder::batman::wire::BATMAN_VERSION;
    // The planning functions are generic over `RouterOps` now; the tests still
    // instantiate a concrete default-profile router to drive them.
    use wayfinder::CentralRouter;
    use wayfinder::auth::DIRECTED_TRAILER_LEN;
    use wayfinder::auth::FANOUT_TRAILER_LEN;
    use wayfinder::auth::OgmAuth;
    use wayfinder::auth::OgmVerdict;
    use wayfinder::batman::wire::BatmanOgmPacket;
    use wayfinder::features::LinkFeatures;
    use wayfinder::interfaces::frame::LinkFrame;
    use wayfinder_auth::Authority;
    use wayfinder_auth::Keypair;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    /// The address the identity seeded with `n` derives.
    ///
    /// Since the key↔address binding (design 09 §5) a certificate's subject is
    /// the address its key derives, so this module pairs `mac(n)` with the
    /// keypair seeded `n` — as `member_auth` already did at every call site —
    /// rather than numbering addresses independently of the keys it mints.
    /// A fan-out declaration at `threshold` for a link carrying frames up to
    /// `max_frame_len` bytes.
    fn fan_out(threshold: u8, max_frame_len: usize) -> FanOut {
        FanOut {
            threshold: core::num::NonZeroU8::new(threshold).unwrap(),
            max_frame_len,
        }
    }

    fn mac(n: u8) -> Mac {
        Keypair::from_seed(&[n; 32]).derived_mac()
    }

    /// An `OgmAuth` for member `m`, seeded deterministically under `authority`,
    /// with its clock set inside the cert's validity window.
    fn member_auth(authority: &Authority, seed: u8, m: Mac) -> OgmAuth {
        let kp = Keypair::from_seed(&[seed; 32]);
        let cert = authority.issue_cert(m, kp.ed_pubkey(), kp.x_pubkey(), 0, 1000);
        let mut auth = OgmAuth::new(kp, cert, authority.trust_anchor());
        auth.set_time(
            core::time::Duration::from_secs(100),
            wayfinder::wayfinder_auth::Clocked::At(100),
        );
        auth.seed_session(wayfinder_auth::SessionEntropy::from_random_bytes(
            [seed; 32],
        ));
        auth
    }

    /// The bytes of a bare 1-hop OGM from `orig` — BATMAN header only, no TVLVs.
    fn bare_ogm_bytes(orig: Mac, seqno: u32, ttl: u8) -> Vec<u8> {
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
        ogm.as_bytes().to_vec()
    }

    /// A signed 1-hop OGM payload from `orig` via `orig_auth` (header + cert/sig
    /// TVLVs) — enough for a peer's `verify_ogm` to learn `orig`'s keys.
    fn signed_ogm_bytes(orig_auth: &mut OgmAuth, orig: Mac, seqno: u32) -> Vec<u8> {
        let mut buf = bare_ogm_bytes(orig, seqno, 50);
        let hdr = buf.len();
        buf.resize(512, 0);
        let len = orig_auth
            .augment_ogm(0, &mut buf, hdr)
            .expect("augment OGM");
        buf.truncate(len);
        buf
    }

    /// One captured mesh output: dst, protocol, an owned copy of the payload,
    /// and how it was to be fanned out.
    #[derive(Debug, PartialEq, Eq)]
    struct Captured {
        dst: Mac,
        protocol: u16,
        payload: Vec<u8>,
        egress: Egress,
    }

    /// A [`MeshSink`] that records every emitted frame and local delivery so a
    /// test can assert on them.
    #[derive(Default)]
    struct CaptureSink {
        mesh: Vec<Captured>,
        local: Vec<Vec<u8>>,
    }

    impl MeshSink for CaptureSink {
        fn emit(&mut self, frame: OutgoingFrame<'_>) -> bool {
            self.mesh.push(Captured {
                dst: frame.dst,
                protocol: frame.protocol,
                payload: frame.payload.to_vec(),
                egress: frame.egress,
            });
            true
        }
        fn deliver_local(&mut self, inner: &[u8]) {
            self.local.push(inner.to_vec());
        }
    }

    /// Build the raw bytes of a link frame: `[dst][src][protocol be][payload]`.
    fn frame_bytes(dst: Mac, src: Mac, protocol: u16, payload: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(dst.as_bytes());
        raw.extend_from_slice(src.as_bytes());
        raw.extend_from_slice(&protocol.to_be_bytes());
        raw.extend_from_slice(payload);
        raw
    }

    /// With auth disabled (the default), `strip_directed` passes a directed
    /// unicast frame through unchanged — same bytes, nothing stripped.
    #[test]
    fn strip_directed_passes_through_when_auth_disabled() {
        let mut router = CentralRouter::new(mac(1));
        let raw = frame_bytes(mac(2), mac(3), DEFAULT_BATMAN_ETHER_TYPE, &[0xaa, 0xbb]);
        let frame = LinkFrame::ref_from_bytes(&raw).unwrap();

        let out = strip_directed(&mut router, frame).expect("auth-off frame is kept");
        assert_eq!(out.as_bytes(), frame.as_bytes());
    }

    /// A due interface produces exactly one OGM per `poll_due_ogms`, addressed
    /// to that interface (`Egress::Iface`) as a BATMAN broadcast.
    #[test]
    fn poll_due_ogms_emits_one_broadcast_per_due_interface() {
        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_ogm(
            0,
            Duration::from_secs(1),
            Duration::from_secs(8),
            Duration::ZERO,
        );

        // Advance to whenever interface 0 first becomes due (Trickle chooses the
        // exact instant), so the test doesn't hard-code the schedule.
        let mut now = Duration::ZERO;
        while router.due_interface(now).is_none() && now < Duration::from_secs(60) {
            now += Duration::from_millis(100);
        }
        assert!(
            router.due_interface(now).is_some(),
            "interface never came due"
        );

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        poll_due_ogms(&mut router, now, &[], &mut tx, &mut sink);

        assert_eq!(sink.mesh.len(), 1, "one due interface => one OGM");
        let ogm = &sink.mesh[0];
        assert_eq!(ogm.dst, Mac::BROADCAST);
        assert_eq!(ogm.protocol, DEFAULT_BATMAN_ETHER_TYPE);
        assert_eq!(ogm.egress, Egress::Iface(0));
        assert!(sink.local.is_empty());
    }

    /// An interface whose Trickle timer is armed but whose `tx_ogm` feature is
    /// off emits no OGM: `poll_due_ogms` skips the emission yet still advances
    /// the timer, so the loop makes progress and terminates.
    #[test]
    fn poll_due_ogms_skips_tx_ogm_disabled_interface() {
        use wayfinder::features::LinkFeatures;

        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_ogm(
            0,
            Duration::from_secs(1),
            Duration::from_secs(8),
            Duration::ZERO,
        );
        // Arm the timer, then disable OGM tx on that same interface.
        let f = LinkFeatures {
            tx_ogm: false,
            ..Default::default()
        };
        router.set_link_features(0, f);

        let mut now = Duration::ZERO;
        while router.due_interface(now).is_none() && now < Duration::from_secs(60) {
            now += Duration::from_millis(100);
        }
        assert!(
            router.due_interface(now).is_some(),
            "interface never came due"
        );

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        poll_due_ogms(&mut router, now, &[], &mut tx, &mut sink);

        assert!(sink.mesh.is_empty(), "tx_ogm off ⇒ no OGM emitted");
        assert!(
            router.due_interface(now).is_none(),
            "timer still advanced so the poll loop terminates"
        );
    }

    /// A due interface produces exactly one keep-alive per
    /// `poll_due_keepalives`, addressed to that interface (`Egress::Iface`).
    #[test]
    fn poll_due_keepalives_emits_one_heartbeat_per_due_interface() {
        let mut router = CentralRouter::new(mac(1));
        router.configure_interface_keepalive(0, Some(Duration::from_secs(1)), Duration::ZERO);

        let mut now = Duration::ZERO;
        while router.due_keepalive_interface(now).is_none() && now < Duration::from_secs(60) {
            now += Duration::from_millis(100);
        }
        assert!(
            router.due_keepalive_interface(now).is_some(),
            "interface never came due"
        );

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        poll_due_keepalives(&mut router, now, &mut tx, &mut sink);

        assert_eq!(sink.mesh.len(), 1, "one due interface => one heartbeat");
        let hb = &sink.mesh[0];
        assert_eq!(hb.dst, Mac::BROADCAST);
        assert_eq!(hb.protocol, DEFAULT_BATMAN_ETHER_TYPE);
        assert_eq!(hb.egress, Egress::Iface(0));
        assert!(sink.local.is_empty());
    }

    /// An interface with no keep-alive configured never appears from
    /// `due_keepalive_interface`, so `poll_due_keepalives` emits nothing for
    /// it — opt-in, unlike the always-armed OGM Trickle timer.
    #[test]
    fn poll_due_keepalives_is_noop_when_no_interface_configured() {
        let mut router = CentralRouter::new(mac(1));
        // No `configure_interface_keepalive` call at all.

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        poll_due_keepalives(
            &mut router,
            Duration::from_secs(1_000_000),
            &mut tx,
            &mut sink,
        );

        assert!(sink.mesh.is_empty());
        assert!(sink.local.is_empty());
    }

    /// A frame with an unknown protocol is dropped by the engine, so
    /// `handle_mesh_frame` plans nothing — no mesh emit, no local delivery.
    #[test]
    fn handle_mesh_frame_on_unknown_protocol_emits_nothing() {
        let mut router = CentralRouter::new(mac(1));
        // 0x9999 is neither BATMAN (0x4305) nor the reserved 0x88B5.
        let raw = frame_bytes(mac(1), mac(2), 0x9999, &[0xde, 0xad]);
        let frame = LinkFrame::ref_from_bytes(&raw).unwrap();

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            frame,
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );

        assert!(sink.mesh.is_empty());
        assert!(sink.local.is_empty());
    }

    /// A received OGM is re-flooded onto **every** interface, the one it
    /// arrived on included — see [`Egress::Auto`].
    #[test]
    fn handle_mesh_frame_reforwards_ogm_onto_every_interface() {
        let mut router = CentralRouter::new(mac(1)); // auth off
        let ogm = bare_ogm_bytes(mac(2), 1, 50);
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let frame = LinkFrame::ref_from_bytes(&link).unwrap();

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            2,
            frame,
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );

        assert_eq!(sink.mesh.len(), 1, "the OGM is re-flooded once");
        assert_eq!(
            sink.mesh[0].egress,
            Egress::Auto,
            "the ingress interface is not excluded"
        );
    }

    /// With auth on, a directed unicast to a neighbor that was never verified has
    /// no pairwise key, so `tag_directed_into` returns `None` — the caller drops
    /// it rather than emit an untagged directed frame in the clear.
    #[test]
    fn tag_directed_into_drops_untaggable_directed_frame() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));

        let body = [0xAAu8, 0xBB, 0xCC];
        let mut buf = body.to_vec();
        buf.resize(body.len() + DIRECTED_TRAILER_LEN, 0);
        let out = tag_directed_into(
            &mut router,
            Duration::ZERO,
            mac(2), // never verified => no pairwise key
            DEFAULT_BATMAN_ETHER_TYPE,
            body.len(),
            &mut buf,
        );
        assert_eq!(out, None, "untaggable directed frame is dropped");
    }

    /// With auth on, a cert-control packet (CertReq/CertReply) carries its own
    /// self-authenticating signature, so `tag_directed_into` leaves it untagged —
    /// returning exactly `body_len`, no trailer — even to an unverified node.
    #[test]
    fn tag_directed_into_leaves_cert_control_untagged() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));

        let body = [BatmanPacketType::CertReq.as_u8(), 0x11, 0x22];
        let mut buf = body.to_vec();
        buf.resize(body.len() + DIRECTED_TRAILER_LEN, 0);
        let out = tag_directed_into(
            &mut router,
            Duration::ZERO,
            mac(2),
            DEFAULT_BATMAN_ETHER_TYPE,
            body.len(),
            &mut buf,
        );
        assert_eq!(out, Some(body.len()), "cert-control frame sent untagged");
    }

    /// The full auth round-trip through the shared core: once two nodes have
    /// exchanged signed OGMs (each holding the other's pairwise key),
    /// `tag_directed_into` on the sender writes a valid tag and `strip_directed`
    /// on the receiver verifies it and returns the inner frame, trailer removed.
    #[test]
    fn tag_then_strip_directed_round_trips_for_verified_neighbor() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        // Receiver A = mac(1) (the router); sender B = mac(2) (a peer auth).
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut peer = member_auth(&authority, 2, mac(2));

        // Mutual OGM verification agrees the pairwise key both ways: the router
        // learns B, and B learns A.
        let ogm_from_peer = signed_ogm_bytes(&mut peer, mac(2), 1);
        assert_eq!(
            router.auth_mut().unwrap().verify_ogm(&ogm_from_peer),
            OgmVerdict::Verified
        );
        let ogm_from_router = signed_ogm_bytes(router.auth_mut().unwrap(), mac(1), 1);
        assert_eq!(peer.verify_ogm(&ogm_from_router), OgmVerdict::Verified);

        // B tags a directed frame addressed to A.
        let inner = [0xDEu8, 0xAD, 0xBE, 0xEF];
        let mut tagged = inner.to_vec();
        tagged.resize(inner.len() + DIRECTED_TRAILER_LEN, 0);
        let (frame, trailer) = tagged.split_at_mut(inner.len());
        peer.tag_directed(mac(1), frame, trailer)
            .expect("peer tags to a verified neighbor");

        // A strips + verifies it, recovering exactly the inner frame.
        let link = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &tagged);
        let stripped = strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap())
            .expect("verified directed frame is kept");
        assert_eq!(
            &stripped.payload[..],
            &inner[..],
            "trailer stripped, inner intact"
        );
    }

    /// An Ethernet card pads a frame to its 60-byte minimum, and a raw-L2 link
    /// hands the padding up. A next-hop challenge is shorter than that: read
    /// with its padding, the tag is looked for in the wrong place, no neighbor
    /// ever proves itself, and a mesh with auth on has no routes.
    #[test]
    fn strip_directed_ignores_the_padding_of_a_short_ethernet_frame() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut peer = member_auth(&authority, 2, mac(2));
        let ogm_from_peer = signed_ogm_bytes(&mut peer, mac(2), 1);
        assert_eq!(
            router.auth_mut().unwrap().verify_ogm(&ogm_from_peer),
            OgmVerdict::Verified
        );
        let ogm_from_router = signed_ogm_bytes(router.auth_mut().unwrap(), mac(1), 1);
        assert_eq!(peer.verify_ogm(&ogm_from_router), OgmVerdict::Verified);

        let body_len = size_of::<BatmanNextHopChallengePacket>() + CHALLENGE_NONCE_LEN;
        let mut tagged = vec![0x5A; body_len + DIRECTED_TRAILER_LEN];
        tagged[0] = BatmanPacketType::NextHopChallenge.as_u8();
        let (body, trailer) = tagged.split_at_mut(body_len);
        peer.tag_directed(mac(1), body, trailer)
            .expect("peer tags to a verified neighbor");
        let body = body.to_vec();

        let mut link = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &tagged);
        assert!(link.len() < 60, "a challenge is short enough to be padded");
        link.resize(60, 0);
        let stripped = strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap())
            .expect("a padded challenge is kept");
        assert_eq!(&stripped.payload[..], &body[..], "without its padding");
    }

    /// A next-hop proof *response* must go back out exactly the interface its
    /// challenge arrived on — never resolved through routing state.
    ///
    /// Unlike the challenge itself (fanned out to every interface for this
    /// exact reason, see `poll_due_challenges`), the response is a reply
    /// planned by `handle_frame_with_metrics` and returned through the generic
    /// `RxOutcome::forward` path, which `handle_mesh_frame` dispatches with
    /// `Egress::Auto` — resolved via `CentralRouter::get_egress_interface`.
    /// That function falls back to the link-quality table whenever the
    /// responder has not *itself* independently proven the challenger yet
    /// (proof is asymmetric and this is a real, if narrow, window: a
    /// responder answering the very first challenge it ever receives from a
    /// newly-discovered neighbor has typically not yet completed its own
    /// reciprocal challenge of that neighbor). The link-quality table is
    /// written from any broadcast frame's `frame.src` on receipt, before any
    /// authentication verdict — so an attacker spoofing the challenger's MAC
    /// on a *different* interface (e.g. replaying one of its genuine OGMs,
    /// gap 1/2's own attack) can steer the response away from the real
    /// challenger, denying exactly the proof exchange this feature exists to
    /// secure. The link-quality poisoning is reproduced inline below, via a
    /// spoofed broadcast on a second interface.
    #[test]
    fn next_hop_response_is_pinned_to_the_arrival_interface() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut challenger = member_auth(&authority, 2, mac(2));

        // The router verifies mac(2) over the genuine link, interface 0.
        let ogm = signed_ogm_bytes(&mut challenger, mac(2), 1);
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        // mac(2) verifies the router right back, so it can tag a directed
        // challenge to it below — the precondition `tag_directed` checks.
        let router_ogm = signed_ogm_bytes(router.auth_mut().unwrap(), mac(1), 1);
        assert_eq!(challenger.verify_ogm(&router_ogm), OgmVerdict::Verified);

        // An attacker elsewhere replays mac(2)'s own (genuinely signed)
        // broadcast OGM on interface 1 with a strong measured signal —
        // exactly gap 1/2's attack — poisoning the link-quality table's
        // opinion of where mac(2) lives, before the router's own reciprocal
        // challenge of mac(2) has had a chance to complete.
        let metrics = LinkMetrics {
            quality: Some(200),
            ..Default::default()
        };
        let mut poison_sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            1,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            metrics,
            &mut tx,
            &[],
            &mut poison_sink,
        );

        // mac(2) genuinely (and correctly, pairwise-tagged like any other
        // directed frame) challenges the router over the real link,
        // interface 0.
        let hdr = wayfinder::batman::wire::BatmanNextHopChallengePacket {
            packet_type: BatmanPacketType::NextHopChallenge.as_u8(),
            version: BATMAN_VERSION,
        };
        let mut inner = hdr.as_bytes().to_vec();
        inner.extend_from_slice(&[0xAB; wayfinder::auth::CHALLENGE_NONCE_LEN]);
        let mut body = inner.clone();
        body.resize(inner.len() + DIRECTED_TRAILER_LEN, 0);
        let (frame, trailer) = body.split_at_mut(inner.len());
        challenger
            .tag_directed(mac(1), frame, trailer)
            .expect("challenger tags to a verified neighbor");
        let challenge = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &body);

        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&challenge).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );

        assert_eq!(sink.mesh.len(), 1, "the challenge is answered");
        assert_eq!(
            sink.mesh[0].egress,
            Egress::Iface(0),
            "the response must return out the interface the challenge arrived \
             on, not wherever routing state (poisonable from another \
             interface) would otherwise send it"
        );
    }

    /// With auth on, a directed frame from a neighbor the router has never
    /// verified fails the pairwise check, so `strip_directed` drops it (returns
    /// `None`) rather than route an unauthenticated frame.
    #[test]
    fn strip_directed_drops_frame_from_unverified_neighbor() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));

        let inner = [BatmanPacketType::Unicast.as_u8(), 0x02, 0x03];
        let mut payload = inner.to_vec();
        payload.resize(inner.len() + DIRECTED_TRAILER_LEN, 0); // bogus zero trailer
        let link = frame_bytes(mac(1), mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        let frame = LinkFrame::ref_from_bytes(&link).unwrap();

        assert!(
            strip_directed(&mut router, frame).is_none(),
            "directed frame from an unverified neighbor is dropped"
        );
    }

    /// Dropping a directed frame that failed its pairwise check also *flags* it:
    /// the drop is a `trace!` nobody is watching, and this is the record that
    /// outlives it.
    ///
    /// Raised onto a scoped board rather than the process-global one: these
    /// tests share a process, and writing the global would leak into every
    /// other test that reads it.
    #[test]
    fn a_frame_failing_pairwise_auth_raises_an_alarm_against_its_source() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));

        let mut payload = [BatmanPacketType::Unicast.as_u8(), 0x02, 0x03].to_vec();
        payload.resize(3 + DIRECTED_TRAILER_LEN, 0); // bogus zero trailer
        let link = frame_bytes(mac(1), mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        let frame = LinkFrame::ref_from_bytes(&link).unwrap();

        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            assert!(strip_directed(&mut router, frame).is_none());
        });

        let snapshot = board.snapshot();
        assert_eq!(snapshot.alarms.len(), 1);
        let raised = &snapshot.alarms[0];
        assert_eq!(raised.kind, AlarmKind::UnauthenticatedTraffic);
        assert_eq!(raised.severity, Severity::Info);
        assert_eq!(
            raised.subject,
            Subject::Node(NodeId::new(&mac(9).0)),
            "attributed to the frame's source, not to the node itself"
        );
    }

    /// A stream of unauthenticated frames from one source is one row with a
    /// count, not one row per frame.
    ///
    /// This is the property that lets the detector above be as naive as it is —
    /// it raises on every frame, from inside the very flood it reports, and
    /// carries no rate limiter of its own. If coalescing ever stopped working
    /// the alarm board would become the flood.
    #[test]
    fn a_flood_of_unauthenticated_frames_coalesces_into_one_row() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));

        let mut payload = [BatmanPacketType::Unicast.as_u8(), 0x02, 0x03].to_vec();
        payload.resize(3 + DIRECTED_TRAILER_LEN, 0);
        let link = frame_bytes(mac(1), mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        let frame = LinkFrame::ref_from_bytes(&link).unwrap();

        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            for _ in 0..500 {
                assert!(strip_directed(&mut router, frame).is_none());
            }
        });

        let snapshot = board.snapshot();
        assert_eq!(snapshot.alarms.len(), 1, "500 frames, one row");
        assert_eq!(
            snapshot.alarms[0].count, 500,
            "and the magnitude is the count"
        );
        assert_eq!(snapshot.dropped, 0, "nothing was refused for want of room");
    }

    /// Two misbehaving sources are two rows, so neither can hide behind the
    /// other: the dedup key is `(kind, subject)`, not `kind` alone.
    #[test]
    fn two_unauthenticated_sources_get_a_row_each() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));

        let mut payload = [BatmanPacketType::Unicast.as_u8(), 0x02, 0x03].to_vec();
        payload.resize(3 + DIRECTED_TRAILER_LEN, 0);

        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            for src in [mac(8), mac(9)] {
                let link = frame_bytes(mac(1), src, DEFAULT_BATMAN_ETHER_TYPE, &payload);
                let frame = LinkFrame::ref_from_bytes(&link).unwrap();
                assert!(strip_directed(&mut router, frame).is_none());
            }
        });

        assert_eq!(board.snapshot().alarms.len(), 2);
    }

    /// A neighbor's next-hop challenge aimed at a *third* node, arriving here
    /// only because it was fanned out onto this interface, is dropped without
    /// raising anything.
    ///
    /// [`poll_due_challenges`] emits every challenge on *every* interface on
    /// purpose — resolving the egress through the link-quality table would let
    /// an attacker who has spoofed a member's source address collect the
    /// challenge instead (see its doc) — so a node with two mesh interfaces
    /// routinely puts a challenge meant for the neighbor on one of them onto
    /// the other as well. Any shared medium produces the same shape without a
    /// fan-out at all: a raw-L2 link on a LAN segment, the LoRa broadcast
    /// medium and BLE advertising all deliver a neighbor's unicasts to every
    /// other node that can hear them.
    ///
    /// The frame is genuinely tagged, under the pairwise key its sender shares
    /// with the node it names — a key this node does not hold and never will,
    /// so it can never verify. Alarming on it made `unauthenticated_traffic`
    /// climb once per neighbor per `seed_interval()` on a perfectly healthy
    /// mesh, burying the one alarm that reports a real attacker under expected
    /// noise: exactly the flood `wayfinder-alarm` exists not to become.
    #[test]
    fn a_fanned_out_challenge_for_another_neighbor_raises_no_alarm() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);

        // mac(2) and mac(3) verify each other, so mac(2) holds a real pairwise
        // key with mac(3): the key the challenge below is tagged under, and the
        // one mac(1) has no way to reproduce.
        let mut third = member_auth(&authority, 3, mac(3));
        let third_ogm = signed_ogm_bytes(&mut third, mac(3), 1);
        assert_eq!(peer.verify_ogm(&third_ogm), OgmVerdict::Verified);

        let hdr = wayfinder::batman::wire::BatmanNextHopChallengePacket {
            packet_type: BatmanPacketType::NextHopChallenge.as_u8(),
            version: BATMAN_VERSION,
        };
        let mut body = hdr.as_bytes().to_vec();
        body.extend_from_slice(&[0x5A; wayfinder::auth::CHALLENGE_NONCE_LEN]);
        let inner_len = body.len();
        body.resize(inner_len + DIRECTED_TRAILER_LEN, 0);
        let (inner, trailer) = body.split_at_mut(inner_len);
        peer.tag_directed(mac(3), inner, trailer)
            .expect("mac(2) tags to its verified neighbor mac(3)");

        // Addressed to mac(3) at the link layer; heard by mac(1) on its second
        // interface, which is the whole bug.
        let link = frame_bytes(mac(3), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &body);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                1,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        });

        assert!(
            board.snapshot().alarms.is_empty(),
            "a frame addressed to another node is not this node's to alarm on"
        );
        assert!(
            sink.mesh.is_empty() && sink.local.is_empty(),
            "and it is dropped, not answered or delivered"
        );
    }

    /// A **fan-out** (`Signature`-form) multicast is not subject to the
    /// address gate, even under a unicast link `dst` naming a third party.
    ///
    /// The deliberate asymmetry with the test above, and the one an
    /// over-eager tightening would break. `verify_fanout` is an Ed25519
    /// signature by `src` over the frame; it takes no `dst`, so unlike a
    /// pairwise tag it verifies perfectly well at a node the link layer did
    /// not address. Gating it would therefore *newly* refuse a frame that
    /// authenticates, and would make "Signature form implies a group `dst`" a
    /// receive-side invariant — where today it is only a property of
    /// `flush_mcast_groups`, the single emitter, which always broadcasts.
    ///
    /// Nothing is lost by leaving it open: a fan-out frame overheard on a
    /// shared medium verifies, so it never reached the alarm this change
    /// exists to silence in the first place.
    #[test]
    fn a_fanout_multicast_is_not_gated_by_the_link_dst() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);

        let mut body = [0u8; 256];
        let n = wayfinder::batman::wire::write_mcast(
            50,
            McastAuthForm::Signature,
            &[mac(1)],
            b"FANOUT-UNDER-A-THIRD-PARTY-DST",
            &mut body,
        )
        .expect("one destination fits");
        let mut trailer = [0u8; wayfinder::auth::FANOUT_TRAILER_LEN];
        peer.sign_fanout(&body[..n], &mut trailer).expect("sign");
        let mut payload = body[..n].to_vec();
        payload.extend_from_slice(&trailer);

        // mac(4) is neither this node nor a group address — the shape the gate
        // drops for a pairwise-tagged sub-type.
        let link = frame_bytes(mac(4), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        let stripped = strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap())
            .expect("a signed fan-out frame authenticates whatever link dst it wears");
        assert_eq!(
            stripped.payload.len(),
            n,
            "and its trailer is stripped exactly as under a broadcast dst"
        );
    }

    /// The other half of that rule, so the fix above cannot quietly become a
    /// blanket silencing: a directed frame that really is addressed to this
    /// node and really fails its proof still raises, over the whole
    /// [`handle_mesh_frame`] path a shell drives rather than through
    /// `strip_directed` on its own.
    ///
    /// Deliberately the *hardest* version of the positive control: a fully
    /// verified neighbor, under this node's own link address, whose trailer is
    /// one byte wrong. The uncredentialed-sender case is the easy one and is
    /// already covered by
    /// [`a_frame_failing_pairwise_auth_raises_an_alarm_against_its_source`];
    /// this one differs from the frame above in exactly one field — the link
    /// `dst` — so it pins that the new gate turns on that field and nothing
    /// else.
    #[test]
    fn a_failed_proof_addressed_to_this_node_still_raises() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);

        let inner = unicast_bytes(mac(1), b"CORRUPTED-IN-FLIGHT");
        let mut payload = inner.clone();
        payload.resize(inner.len() + DIRECTED_TRAILER_LEN, 0);
        let (body, trailer) = payload.split_at_mut(inner.len());
        peer.tag_directed(mac(1), body, trailer)
            .expect("the verified peer tags toward this node");
        // One flipped bit in an otherwise genuine tag: the sender is a member
        // in good standing, and the frame still cannot verify.
        payload[inner.len()] ^= 0x01;

        let link = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        });

        let snapshot = board.snapshot();
        assert_eq!(snapshot.alarms.len(), 1, "addressed to us, so it is ours");
        assert_eq!(snapshot.alarms[0].kind, AlarmKind::UnauthenticatedTraffic);
        assert_eq!(
            snapshot.alarms[0].subject,
            Subject::Node(NodeId::new(&mac(2).0))
        );
        assert!(
            sink.local.is_empty(),
            "and it is still dropped, not delivered"
        );
    }

    // ---- plan_dispatch ----------------------------------------------------
    //
    // Egress resolution and the per-link transmit gate were written out in all
    // three driver shells once. That made a correctness invariant a thing you
    // could fix in one shell and silently leave broken in two. These pin the
    // shared decision so the shells can be reduced to "do the I/O for each
    // interface in the plan".

    // ---- event-loop handlers ----------------------------------------------
    //
    // The two arms every shell's event loop drives — "a link produced a recv
    // result" and "the periodic timer fired" — are the same logic in each, so
    // they belong beside the rest of the planning core rather than in one
    // shell. The `Err` arm in particular disagreed between shells (`warn!` on
    // the host, `trace!` on embedded); these pin the settled behaviour.

    /// A received OGM planned through `handle_link_result` reaches the engine
    /// and produces the same re-flood `handle_mesh_frame` would.
    #[test]
    fn handle_link_result_plans_a_received_frame() {
        let mut router = router_with_interfaces(2);
        let ogm = bare_ogm_bytes(mac(2), 7, 50);
        let bytes = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();

        let mut tx = [0u8; 256];
        let mut sink = CaptureSink::default();
        handle_link_result(
            Duration::from_secs(1),
            &mut router,
            0,
            Ok(wayfinder::link::Received {
                frame,
                metrics: LinkMetrics::default(),
            }),
            &mut [0u8; 256],
            &mut tx,
            &[],
            &mut sink,
        );

        assert_eq!(router.originator_count(), 1, "the OGM reached the engine");
        assert_eq!(sink.mesh.len(), 1, "and was planned for re-flood");
    }

    /// A link `recv` error costs the iteration nothing but a log line: no
    /// frames planned, no panic. Transient by contract — a reconnecting
    /// transport returns `Io` until a later call succeeds — so it must never
    /// take down the loop.
    #[test]
    fn handle_link_result_drops_a_recv_error() {
        let mut router = router_with_interfaces(2);
        let mut tx = [0u8; 256];
        let mut sink = CaptureSink::default();

        handle_link_result(
            Duration::from_secs(1),
            &mut router,
            0,
            Err(interfaces::link::LinkError::Io),
            &mut [0u8; 256],
            &mut tx,
            &[],
            &mut sink,
        );

        assert!(sink.mesh.is_empty(), "a recv error plans nothing");
        assert!(sink.local.is_empty());
    }

    /// …and raises an alarm against the interface that produced it, so a link
    /// that has quietly stopped receiving is visible without anyone watching
    /// `trace!` at the moment it happened.
    ///
    /// Attributed to the interface rather than the node: one dead radio on a
    /// multi-link node is a different condition from the node being unwell, and
    /// folding them together would let a working link's silence be explained by
    /// a broken one's noise.
    #[test]
    fn a_link_recv_error_raises_an_alarm_against_that_interface() {
        let mut router = router_with_interfaces(2);
        let mut tx = [0u8; 256];
        let mut sink = CaptureSink::default();

        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            for _ in 0..3 {
                handle_link_result(
                    Duration::from_secs(1),
                    &mut router,
                    1,
                    Err(interfaces::link::LinkError::Io),
                    &mut [0u8; 256],
                    &mut tx,
                    &[],
                    &mut sink,
                );
            }
        });

        let snapshot = board.snapshot();
        assert_eq!(snapshot.alarms.len(), 1, "three errors, one row");
        let raised = &snapshot.alarms[0];
        assert_eq!(raised.kind, AlarmKind::LinkErrors);
        assert_eq!(raised.subject, Subject::Interface(1));
        assert_eq!(raised.count, 3);
    }

    /// Report `n` failed sends on interface 1 and return what that raised.
    fn alarms_after_failed_sends(
        n: usize,
        error: fn() -> LinkError,
    ) -> std::vec::Vec<wayfinder_alarm::Alarm> {
        let mut router = router_with_interfaces(2);
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            for _ in 0..n {
                note_send_result(&mut router, 1, Err(error()), Duration::from_secs(1));
            }
        });
        board.snapshot().alarms
    }

    /// A busy medium is ordinary until it lasts: the first few drops are
    /// counted and say nothing, and then the link is overloaded.
    #[test]
    fn a_link_that_stays_busy_is_overloaded() {
        assert!(alarms_after_failed_sends(4, || LinkError::MediumBusy).is_empty());

        let alarms = alarms_after_failed_sends(6, || LinkError::MediumBusy);
        assert_eq!(alarms.len(), 1, "{alarms:?}");
        assert_eq!(alarms[0].kind, AlarmKind::Overloaded);
        assert_eq!(alarms[0].subject, Subject::Interface(1));
        assert_eq!(alarms[0].severity, Severity::Warning);
    }

    /// A link that fails outright is broken, not overloaded. It says so at
    /// once, and more loudly when it keeps failing.
    #[test]
    fn a_failed_send_is_a_link_error_that_escalates() {
        let alarms = alarms_after_failed_sends(1, || LinkError::Io);
        assert_eq!(alarms.len(), 1, "{alarms:?}");
        assert_eq!(alarms[0].kind, AlarmKind::LinkErrors);
        assert_eq!(alarms[0].severity, Severity::Info);

        let alarms = alarms_after_failed_sends(5, || LinkError::TransmitFailed);
        assert_eq!(alarms.len(), 1, "{alarms:?}");
        assert_eq!(alarms[0].kind, AlarmKind::LinkErrors);
        assert_eq!(alarms[0].severity, Severity::Warning);
    }

    /// A slot with no radio drops nothing, because it was never a link.
    #[test]
    fn an_absent_link_neither_counts_nor_alarms() {
        assert!(alarms_after_failed_sends(50, || LinkError::NotPresent).is_empty());
        let mut router = CentralRouter::new(mac(1));
        let now = Duration::from_secs(1);
        note_send_result(&mut router, 0, Err(LinkError::NotPresent), now);
        assert_eq!(router.num_interfaces(), 0);
    }

    #[test]
    fn send_results_reach_the_routers_counts() {
        let mut router = CentralRouter::new(mac(1));
        let now = Duration::from_secs(1);
        note_send_result(&mut router, 0, Ok(100), now);
        note_send_result(&mut router, 0, Err(LinkError::MediumBusy), now);
        note_send_result(&mut router, 0, Err(LinkError::Io), now);
        note_send_result(&mut router, 0, Err(LinkError::BufferFull), now);

        let drops = router.interface_tx_drops(0, now).unwrap();
        assert_eq!((drops.busy, drops.failed), (1, 2));
        let sent = router
            .interface_throughput(0, now + Duration::from_secs(1))
            .unwrap();
        assert!(sent.tx_bps > 0.0);
    }

    /// The outgoing buffer serves every link, so its alarm names the node.
    #[test]
    fn an_outgoing_buffer_that_stays_full_is_overloaded() {
        let mut router = router_with_interfaces(2);
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || note_staging(&mut router, 1, 9));
        assert!(board.snapshot().alarms.is_empty(), "one pass is a burst");

        wayfinder_alarm::with_board(&board, || {
            for _ in 0..4 {
                note_staging(&mut router, 1, 1);
            }
        });
        let alarms = board.snapshot().alarms;
        assert_eq!(alarms.len(), 1, "{alarms:?}");
        assert_eq!(alarms[0].kind, AlarmKind::Overloaded);
        assert_eq!(alarms[0].subject, Subject::None);
        assert_eq!(router.staging_drops(), 13);
    }

    /// A frame that arrived but did not parse is the *sender's* fault, and the
    /// sender can be anyone in radio range. Alarming on it would let a stranger
    /// keep an interface's `LinkErrors` row permanently latched and hide a real
    /// link fault behind it (#77), so it is dropped at `trace!` like any other
    /// malformed peer input — and plans nothing, as every recv error does.
    #[test]
    fn a_malformed_frame_raises_no_alarm() {
        let mut router = router_with_interfaces(2);
        let mut tx = [0u8; 256];
        let mut sink = CaptureSink::default();

        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            handle_link_result(
                Duration::from_secs(1),
                &mut router,
                1,
                Err(interfaces::link::LinkError::MalformedFrame),
                &mut [0u8; 256],
                &mut tx,
                &[],
                &mut sink,
            );
        });

        assert!(sink.mesh.is_empty() && sink.local.is_empty());
        assert!(
            board.snapshot().alarms.is_empty(),
            "a peer's malformed frame is not a link fault"
        );
    }

    /// The periodic arm drives both schedules in one call: an interface due an
    /// OGM and an interface due a keep-alive both emit.
    #[test]
    fn poll_due_all_drives_ogms_and_keepalives_together() {
        let mut router = router_with_interfaces(1);
        router.configure_interface_keepalive(0, Some(Duration::from_secs(1)), Duration::ZERO);

        // Advance to where both schedules have fired.
        let mut now = Duration::ZERO;
        while router.due_interface(now).is_none() && now < Duration::from_secs(60) {
            now += Duration::from_millis(100);
        }
        now += Duration::from_secs(2);

        let mut tx = [0u8; 256];
        let mut sink = CaptureSink::default();
        poll_due_all(&mut router, now, &[], &mut tx, &mut sink);

        let types: Vec<u8> = sink
            .mesh
            .iter()
            .filter_map(|f| f.payload.first().copied())
            .collect();
        assert!(
            types.contains(&BatmanPacketType::Ogm.as_u8()),
            "the OGM schedule fired: {types:?}"
        );
        assert!(
            types.contains(&BatmanPacketType::Keepalive.as_u8()),
            "the keep-alive schedule fired in the same call: {types:?}"
        );
    }

    /// A router whose OGMs from two neighbours have both come in, so that two
    /// answers wait, and the instant by which both are due.
    fn router_with_two_waiting() -> (CentralRouter, Duration) {
        let mut router = router_with_interfaces(1);
        router.pace_refloods();
        let mut tx = [0u8; 256];
        for n in [2, 3] {
            let raw = frame_bytes(
                Mac::BROADCAST,
                mac(n),
                DEFAULT_BATMAN_ETHER_TYPE,
                &bare_ogm_bytes(mac(n), 1, 50),
            );
            let frame = LinkFrame::ref_from_bytes(&raw).unwrap();
            let out = router.handle_frame(Duration::ZERO, 0, frame, &mut tx, &mut ());
            assert!(out.forward.is_none(), "it waits");
        }
        let due = router.reflood_window(0);
        (router, due)
    }

    /// What waited leaves on the one interface it waited for, and the deadline
    /// a shell sleeps on is discharged.
    #[test]
    fn poll_due_all_sends_what_has_waited() {
        let (mut router, due) = router_with_two_waiting();
        let mut tx = [0u8; 256];
        let mut sink = CaptureSink::default();
        poll_due_all(&mut router, due, &[], &mut tx, &mut sink);

        let echo = BatmanPacketType::OgmEcho.as_u8();
        let echoes: Vec<_> = sink
            .mesh
            .iter()
            .filter(|f| f.payload.first() == Some(&echo))
            .map(|f| (f.dst, f.egress))
            .collect();
        assert_eq!(echoes, [(Mac::BROADCAST, Egress::Iface(0)); 2]);
        assert_eq!(router.next_reflood_after(due), None);
    }

    /// A sink with one place left, as a board's staging buffer can be.
    #[derive(Default)]
    struct OnePlace(CaptureSink);

    impl MeshSink for OnePlace {
        fn emit(&mut self, frame: OutgoingFrame<'_>) -> bool {
            self.has_room() && self.0.emit(frame)
        }
        fn has_room(&self) -> bool {
            self.0.mesh.is_empty()
        }
    }

    /// What finds no room is kept for the next pass, not lost.
    #[test]
    fn a_full_sink_leaves_the_rest_waiting() {
        let (mut router, due) = router_with_two_waiting();
        let mut tx = [0u8; 256];
        let mut sink = OnePlace::default();
        poll_due_refloods(&mut router, due, &[], &mut tx, &mut sink);
        assert_eq!(sink.0.mesh.len(), 1);
        assert_eq!(router.next_reflood_after(due), Some(Duration::ZERO));

        let mut sink = OnePlace::default();
        poll_due_refloods(&mut router, due, &[], &mut tx, &mut sink);
        assert_eq!(sink.0.mesh.len(), 1);
        assert_eq!(router.next_reflood_after(due), None);
    }

    /// The periodic arm sends the delivery reports that have fallen due, each
    /// left for the router to route.
    #[test]
    fn poll_due_all_sends_due_delivery_reports() {
        type HostRouter = wayfinder::router_for!(wayfinder::host);
        // A host-sized router does not fit a test thread's stack.
        std::thread::Builder::new()
            .stack_size(32 << 20)
            .spawn(|| {
                let mut source = HostRouter::with_capacities(mac(1));
                source.set_boot_epoch(1).expect("first epoch");
                source.set_link_features(
                    0,
                    LinkFeatures {
                        track_data: true,
                        ..Default::default()
                    },
                );
                // Heard once, so that it is known where to send to it.
                let raw = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &[0x7f]);
                let frame = LinkFrame::ref_from_bytes(&raw).unwrap();
                let _ = source.handle_frame(Duration::ZERO, 0, frame, &mut [0u8; 256], &mut ());
                let mut sink_node = HostRouter::with_capacities(mac(2));

                let mut tx = [0u8; 256];
                let data = source
                    .handle_local(Duration::ZERO, mac(2), b"data", &mut tx)
                    .expect("sent");
                let raw = frame_bytes(mac(2), mac(1), DEFAULT_BATMAN_ETHER_TYPE, data.payload);
                let frame = LinkFrame::ref_from_bytes(&raw).unwrap();
                let mut reply = [0u8; 256];
                let _ = sink_node.handle_frame(Duration::ZERO, 0, frame, &mut reply, &mut ());

                let due = sink_node
                    .next_delivery_after(Duration::ZERO)
                    .expect("a report is owed");
                let mut sink = CaptureSink::default();
                poll_due_deliveries(&mut sink_node, Duration::ZERO, &mut tx, &mut sink);
                assert!(sink.mesh.is_empty(), "not due yet");
                poll_due_all(&mut sink_node, due, &[], &mut tx, &mut sink);
                let reports: Vec<&Captured> = sink
                    .mesh
                    .iter()
                    .filter(|f| {
                        f.payload.first() == Some(&BatmanPacketType::DeliveryReportOpen.as_u8())
                    })
                    .collect();
                assert_eq!(reports.len(), 1);
                assert_eq!(reports[0].dst, mac(1));
                assert_eq!(reports[0].egress, Egress::Auto);
            })
            .expect("thread")
            .join()
            .expect("no panic");
    }

    wayfinder::define_profile! {
        /// The default capacities, with room to track.
        pub tracking {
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
            tracked_dests: 2,
            reporting_sources: 2,
        }
    }

    type TrackingRouter = wayfinder::router_for!(tracking);

    /// A router with a boot epoch, tracking on interface 0 only.
    fn tracking_router(ident: Mac) -> TrackingRouter {
        let mut router = TrackingRouter::with_capacities(ident);
        router.set_boot_epoch(1).expect("first epoch");
        router.set_link_features(
            0,
            LinkFeatures {
                track_data: true,
                ..Default::default()
            },
        );
        router
    }

    /// Hand `router` a frame from `from`, which teaches it where `from` is.
    fn hear(router: &mut TrackingRouter, idx: usize, from: Mac, dst: Mac, payload: &[u8]) {
        let raw = frame_bytes(dst, from, DEFAULT_BATMAN_ETHER_TYPE, payload);
        let frame = LinkFrame::ref_from_bytes(&raw).unwrap();
        let _ = router.handle_frame(Duration::ZERO, idx, frame, &mut [0u8; 256], &mut ());
    }

    /// Design 46 test 2c: a frame leaves on the link that decided whether it is
    /// tracked, whatever the router would answer by the time it is dispatched.
    #[test]
    fn a_pinned_frame_leaves_on_the_link_it_was_built_for() {
        let mut router = tracking_router(mac(1));
        hear(&mut router, 0, mac(2), mac(1), &[0x7f]);
        let mut buf = std::vec![0u8; 256];
        let frame = router
            .handle_local(Duration::ZERO, mac(2), b"data", &mut buf)
            .expect("sent");
        let (len, egress) = (frame.payload.len(), Egress::pinned(frame.egress));
        assert_eq!(egress, Egress::Iface(0));

        // Its neighbour is now better heard on the link that does not track.
        for _ in 0..50 {
            let raw = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &[0x7f]);
            let frame = LinkFrame::ref_from_bytes(&raw).unwrap();
            for (idx, quality) in [(0, 1), (1, 255)] {
                let metrics = LinkMetrics {
                    quality: Some(quality),
                    ..Default::default()
                };
                let _ = router.handle_frame_with_metrics(
                    Duration::ZERO,
                    idx,
                    frame,
                    metrics,
                    &mut [0u8; 256],
                    &mut (),
                );
            }
        }
        assert_eq!(
            router.get_egress_interface(Duration::ZERO, mac(2)),
            Some(EgressInterface::Interface(1)),
            "precondition: a second lookup would move the frame"
        );
        let plan = plan_dispatch(
            &mut router,
            Duration::ZERO,
            mac(2),
            DEFAULT_BATMAN_ETHER_TYPE,
            egress,
            len,
            &mut buf,
            &[None, None],
        )
        .expect("planned");
        assert_eq!(plan.targets().iter().collect::<Vec<_>>(), std::vec![0]);
    }

    /// Design 46 test 2b.
    #[test]
    fn a_tracked_frame_over_its_links_cap_is_voided_not_lost() {
        let mut router = tracking_router(mac(1));
        hear(&mut router, 0, mac(2), mac(1), &[0x7f]);
        let mut send = |cap: usize| {
            let mut buf = std::vec![0u8; 256];
            let frame = router
                .handle_local(Duration::ZERO, mac(2), b"data", &mut buf)
                .expect("sent");
            let (len, egress) = (frame.payload.len(), Egress::pinned(frame.egress));
            let sent = !plan_dispatch(
                &mut router,
                Duration::ZERO,
                mac(2),
                DEFAULT_BATMAN_ETHER_TYPE,
                egress,
                len,
                &mut buf,
                &[Some(fan_out(2, cap))],
            )
            .expect("planned")
            .targets()
            .is_empty();
            (sent, router.delivery_counters().data_unsent)
        };
        // 23 bytes of header and 4 of data, behind the link header.
        let fits = LINK_FRAME_HEADER_LEN + 27;
        assert_eq!(send(fits), (true, 0));
        assert_eq!(send(fits - 1), (false, 1));
        let sent: u32 = router
            .delivery_by_first_hop(Duration::ZERO)
            .map(|row| row.sent)
            .sum();
        assert_eq!(sent, 1);
    }

    /// The other two ways a numbered frame can end here without being sent. A
    /// neighbour that never saw it must not be charged for it.
    #[test]
    fn a_tracked_frame_that_cannot_be_dispatched_is_voided_not_lost() {
        // No such link, then a next hop this node holds no key for.
        for (auth, links) in [(false, 0), (true, 1)] {
            let mut router = tracking_router(mac(1));
            if auth {
                let authority = Authority::from_seed(&[1; 32], 0xABCD);
                router.set_auth(member_auth(&authority, 1, mac(1)));
            }
            hear(&mut router, 0, mac(2), mac(1), &[0x7f]);
            let mut buf = std::vec![0u8; 256];
            let frame = router
                .handle_local(Duration::ZERO, mac(2), b"data", &mut buf)
                .expect("built");
            let (len, egress) = (frame.payload.len(), Egress::pinned(frame.egress));
            let plan = plan_dispatch(
                &mut router,
                Duration::ZERO,
                mac(2),
                DEFAULT_BATMAN_ETHER_TYPE,
                egress,
                len,
                &mut buf,
                &std::vec![None; links],
            );
            assert!(plan.is_none_or(|plan| plan.targets().is_empty()));
            let sent: u32 = router
                .delivery_by_first_hop(Duration::ZERO)
                .map(|row| row.sent)
                .sum();
            assert_eq!(sent, 0, "auth {auth}");
            assert_eq!(router.delivery_counters().data_unsent, 1);
        }
    }

    /// Three nodes in a line, on one lossless link each hop, with a clock.
    ///
    /// Only here because the harness in `wayfinder-test` runs the default
    /// profile, which has no room to track.
    struct Line {
        nodes: Vec<TrackingRouter>,
        now: Duration,
        /// The middle node forwards everything but tracked data.
        withholds: bool,
        /// Every OGM put on the air, in order, with its sender.
        ogms: Vec<(usize, Vec<u8>)>,
        /// Host frames delivered at the far end.
        delivered: usize,
    }

    impl Line {
        fn new(track: bool) -> Self {
            let nodes = (1..=3)
                .map(|n| {
                    let mut router = TrackingRouter::with_capacities(mac(n));
                    if track {
                        router = tracking_router(mac(n));
                    }
                    router.configure_interface_ogm(
                        0,
                        Duration::from_secs(1),
                        Duration::from_secs(8),
                        Duration::ZERO,
                    );
                    router
                })
                .collect();
            let mut line = Self {
                nodes,
                now: Duration::ZERO,
                withholds: false,
                ogms: Vec::new(),
                delivered: 0,
            };
            line.run(30_000, false);
            assert_eq!(
                line.nodes[0].resolve_route(line.now, mac(3)).0,
                mac(2),
                "precondition: the route runs through the middle"
            );
            line
        }

        /// Step to `for_ms` from now, 100 ms at a time, with the first node
        /// sending to the last each step if `traffic`.
        fn run(&mut self, for_ms: u64, traffic: bool) {
            for _ in 0..for_ms / 100 {
                self.now += Duration::from_millis(100);
                if traffic {
                    let mut buf = [0u8; 256];
                    let frame = self.nodes[0]
                        .handle_local(self.now, mac(3), b"data", &mut buf)
                        .expect("sent");
                    let staged = Captured {
                        dst: frame.dst,
                        protocol: frame.protocol,
                        payload: frame.payload.to_vec(),
                        egress: Egress::pinned(frame.egress),
                    };
                    self.carry(0, std::vec![staged]);
                }
                for from in 0..self.nodes.len() {
                    let mut sink = CaptureSink::default();
                    poll_due_all(
                        &mut self.nodes[from],
                        self.now,
                        &[],
                        &mut [0u8; 256],
                        &mut sink,
                    );
                    self.carry(from, sink.mesh);
                }
            }
        }

        /// Put `frames` on the air from node `from`, and everything they cause.
        fn carry(&mut self, from: usize, frames: Vec<Captured>) {
            for mut frame in frames {
                let kind = frame.payload.first().copied();
                if kind == Some(BatmanPacketType::Ogm.as_u8()) {
                    self.ogms.push((from, frame.payload.clone()));
                }
                let tracked = kind == Some(BatmanPacketType::UnicastTrackedOpen.as_u8());
                if from == 1 && self.withholds && tracked {
                    continue;
                }
                let len = frame.payload.len();
                frame.payload.resize(len + DIRECTED_TRAILER_LEN, 0);
                let plan = plan_dispatch(
                    &mut self.nodes[from],
                    self.now,
                    frame.dst,
                    frame.protocol,
                    frame.egress,
                    len,
                    &mut frame.payload,
                    &[None],
                )
                .expect("an open mesh");
                if plan.targets().is_empty() {
                    continue;
                }
                let sender = self.nodes[from].self_ident();
                let raw = frame_bytes(frame.dst, sender, frame.protocol, plan.payload());
                for to in [from.wrapping_sub(1), from + 1] {
                    let Some(node) = self.nodes.get_mut(to) else {
                        continue;
                    };
                    if frame.dst != Mac::BROADCAST && frame.dst != node.self_ident() {
                        continue;
                    }
                    let mut sink = CaptureSink::default();
                    let received = Received {
                        frame: LinkFrame::ref_from_bytes(&raw).unwrap(),
                        metrics: LinkMetrics::default(),
                    };
                    handle_link_result(
                        self.now,
                        node,
                        0,
                        Ok(received),
                        &mut [0u8; 256],
                        &mut [0u8; 256],
                        &[None],
                        &mut sink,
                    );
                    if to == 2 {
                        self.delivered += sink.local.len();
                    }
                    self.carry(to, sink.mesh);
                }
            }
        }

        /// The first node's ratio for its first hop.
        fn ratio(&self) -> Option<u8> {
            self.nodes[0]
                .delivery_by_first_hop(self.now)
                .find(|row| row.dest == mac(3))
                .and_then(|row| row.ratio)
        }
    }

    /// Design 46 test 7: a relay that keeps routing but withholds the data is
    /// told on, within a timeout and two windows.
    #[test]
    fn a_relay_that_withholds_data_raises_the_alarm() {
        let board = std::sync::Arc::new(wayfinder_alarm::SharedBoard::new());
        wayfinder_alarm::with_board(&board, || {
            let mut line = Line::new(true);
            line.run(10_000, true);
            assert_eq!(line.delivered, 100);
            assert_eq!(line.ratio(), Some(255));
            assert!(board.snapshot().alarms.is_empty(), "nothing is lost yet");

            line.withholds = true;
            line.run(8_000, true);
            assert_eq!(line.delivered, 100);
            assert!(line.ratio().is_some_and(|ratio| ratio < 128));
        });
        let alarms = board.snapshot().alarms;
        assert_eq!(alarms.len(), 1);
        assert_eq!(alarms[0].kind, AlarmKind::DataNotDelivered);
        assert_eq!(
            alarms[0].subject,
            Subject::Node(NodeId::new(mac(2).as_bytes()))
        );
    }

    /// Design 46 test 8: tracking detects, and moves nothing.
    #[test]
    fn tracking_changes_no_route_and_no_ogm() {
        let run = |track: bool| {
            let mut line = Line::new(track);
            line.withholds = true;
            line.run(20_000, true);
            assert_eq!(line.ratio().is_some(), track);
            let route = line.nodes[0].resolve_route(line.now, mac(3));
            (route, line.ogms)
        };
        assert_eq!(run(true), run(false));
    }

    /// An empty set yields nothing and claims nothing.
    #[test]
    fn interface_set_empty() {
        let set = InterfaceSet::default();
        assert!(set.is_empty());
        assert_eq!(set.iter().count(), 0);
        assert!(!set.contains(0));
    }

    /// Membership round-trips, and `iter` yields ascending indices.
    #[test]
    fn interface_set_holds_and_orders_its_members() {
        let mut set = InterfaceSet::default();
        for idx in [3, 0, 7] {
            set.insert(idx);
        }
        assert!(!set.is_empty());
        assert_eq!(set.iter().collect::<Vec<_>>(), std::vec![0, 3, 7]);
        assert!(set.contains(3));
        assert!(!set.contains(1));
    }

    /// At capacity: the last representable index is index 31, and every index
    /// below it is held simultaneously.
    #[test]
    fn interface_set_at_capacity() {
        let mut set = InterfaceSet::default();
        for idx in 0..InterfaceSet::CAPACITY {
            set.insert(idx);
        }
        assert_eq!(set.iter().count(), InterfaceSet::CAPACITY);
        assert!(set.contains(InterfaceSet::CAPACITY - 1));
    }

    /// Past capacity: ignored, not aliased onto a low bit — the failure mode
    /// that would silently transmit on the wrong interface. `contains` must not
    /// panic on a wild index either (`1 << 64` would be UB-adjacent).
    #[test]
    fn interface_set_ignores_indices_past_capacity() {
        let mut set = InterfaceSet::default();
        set.insert(InterfaceSet::CAPACITY);
        set.insert(InterfaceSet::CAPACITY + 1);
        set.insert(usize::MAX);

        assert!(
            set.is_empty(),
            "an out-of-range index must not alias onto a low interface"
        );
        assert!(!set.contains(InterfaceSet::CAPACITY));
        assert!(!set.contains(usize::MAX));
    }

    /// A router with `n` interfaces configured, each on a fast Trickle schedule
    /// so egress resolution has real interfaces to choose between.
    fn router_with_interfaces(n: usize) -> CentralRouter {
        let mut router = CentralRouter::new(mac(1));
        for idx in 0..n {
            router.configure_interface_ogm(
                idx,
                Duration::from_secs(1),
                Duration::from_secs(8),
                Duration::ZERO,
            );
        }
        router
    }

    /// Plan a broadcast (the flood path) of `payload` and collect the target
    /// interface indices, or `None` if the frame is to be dropped outright.
    ///
    /// Collects inside the helper because a [`DispatchPlan`] borrows the buffer
    /// it was planned against, which is local to this function.
    fn plan_broadcast(
        router: &mut CentralRouter,
        payload: &[u8],
        num_interfaces: usize,
    ) -> Option<Vec<usize>> {
        let mut buf = payload.to_vec();
        buf.resize(payload.len() + DIRECTED_TRAILER_LEN, 0);
        plan_dispatch(
            router,
            Duration::from_secs(1),
            Mac::BROADCAST,
            DEFAULT_BATMAN_ETHER_TYPE,
            Egress::Auto,
            payload.len(),
            &mut buf,
            &std::vec![None; num_interfaces],
        )
        .map(|plan| plan.targets().iter().collect())
    }

    /// A per-link OGM names its interface directly and is **not** re-gated
    /// here: `poll_due_ogms` already consulted that link's `tx_ogm` before
    /// emitting, so gating twice would be both redundant and wrong.
    #[test]
    fn explicit_interface_egress_targets_exactly_that_interface() {
        let mut router = router_with_interfaces(4);
        let payload = [BatmanPacketType::Ogm.as_u8(), 0x02, 0x03];
        let mut buf = payload.to_vec();
        buf.resize(payload.len() + DIRECTED_TRAILER_LEN, 0);

        let plan = plan_dispatch(
            &mut router,
            Duration::from_secs(1),
            Mac::BROADCAST,
            DEFAULT_BATMAN_ETHER_TYPE,
            Egress::Iface(2),
            payload.len(),
            &mut buf,
            &[None; 4],
        )
        .expect("a per-link OGM is always dispatchable");

        assert_eq!(plan.targets().iter().collect::<Vec<_>>(), std::vec![2]);
        assert_eq!(plan.payload(), payload, "auth off ⇒ body only, no trailer");
    }

    /// A broadcast with no ingress interface floods every interface.
    #[test]
    fn broadcast_floods_every_interface() {
        let mut router = router_with_interfaces(4);
        let targets = plan_broadcast(&mut router, &[BatmanPacketType::Ogm.as_u8(), 0x02], 4)
            .expect("a broadcast is dispatchable");

        assert_eq!(targets, std::vec![0, 1, 2, 3]);
    }

    /// The per-link transmit gate suppresses a traffic class on a link
    /// configured not to carry it, without touching the other links.
    #[test]
    fn transmit_gate_removes_a_link_from_the_flood() {
        let mut router = router_with_interfaces(4);
        let off = LinkFeatures {
            tx_ogm: false,
            ..Default::default()
        };
        router.set_link_features(2, off);

        let targets = plan_broadcast(&mut router, &[BatmanPacketType::Ogm.as_u8(), 0x02], 4)
            .expect("a broadcast is dispatchable");

        assert_eq!(
            targets,
            std::vec![0, 1, 3],
            "the `tx_ogm`-off link is dropped from the fan-out"
        );
    }

    /// The fan-out is bounded by the driver's actual interface count, not the
    /// router's capacity — a shell with two links must not be told to transmit
    /// on eight.
    #[test]
    fn fanout_is_bounded_by_the_drivers_interface_count() {
        let mut router = router_with_interfaces(8);
        let targets = plan_broadcast(&mut router, &[BatmanPacketType::Ogm.as_u8(), 0x02], 2)
            .expect("a broadcast is dispatchable");

        assert_eq!(targets, std::vec![0, 1]);
    }

    /// A directed frame that cannot be authenticated is **dropped**, never
    /// emitted in the clear: no plan at all, rather than an empty target set.
    #[test]
    fn untaggable_directed_frame_yields_no_plan() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = router_with_interfaces(2);
        router.set_auth(member_auth(&authority, 1, mac(1)));

        // mac(9) is an unverified neighbour: no pairwise key, so no tag.
        let payload = [BatmanPacketType::Unicast.as_u8(), 0x02, 0x03];
        let mut buf = payload.to_vec();
        buf.resize(payload.len() + DIRECTED_TRAILER_LEN, 0);

        assert!(
            plan_dispatch(
                &mut router,
                Duration::from_secs(1),
                mac(9),
                DEFAULT_BATMAN_ETHER_TYPE,
                Egress::Auto,
                payload.len(),
                &mut buf,
                &[None; 2],
            )
            .is_none(),
            "an untaggable directed frame is dropped, not emitted untagged"
        );
    }

    /// No known route and nothing to flood ⇒ a plan with no targets. Distinct
    /// from `None`, which means "drop this frame".
    #[test]
    fn unroutable_unicast_plans_no_targets() {
        let mut router = router_with_interfaces(2);
        let payload = [BatmanPacketType::Unicast.as_u8(), 0x02];
        let mut buf = payload.to_vec();
        buf.resize(payload.len() + DIRECTED_TRAILER_LEN, 0);

        let plan = plan_dispatch(
            &mut router,
            Duration::from_secs(1),
            mac(200),
            DEFAULT_BATMAN_ETHER_TYPE,
            Egress::Auto,
            payload.len(),
            &mut buf,
            &[None; 2],
        )
        .expect("auth off ⇒ always dispatchable");

        assert!(
            plan.targets().is_empty(),
            "no route to an unknown destination ⇒ nothing to transmit"
        );
    }

    /// A next-hop proof frame must be addressed to *this node*. Both proof
    /// types are point-to-point by construction — a challenger unicasts to the
    /// candidate, and the candidate unicasts the answer back — so a multicast
    /// destination is malformed, never something a legitimate peer emits.
    ///
    /// The *second* line of the defense, and deliberately kept as one.
    /// `required_proof` refuses this frame a step earlier — a proof
    /// sub-type is directed, so it needs a valid trailer whatever link dst it
    /// wears — but that check and this one key on different fields, so a
    /// regression in the sub-type table cannot reopen the reflection primitive
    /// on its own. This test runs with auth **on**, which is the case where
    /// both checks are live; it is asserting the second one still holds even
    /// though the first would have caught the same frame.
    #[test]
    fn a_broadcast_addressed_challenge_is_never_answered() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut member = member_auth(&authority, 2, mac(2));

        // The router learns mac(2) as a verified, live neighbor on interface 0,
        // so `answer_challenge` would otherwise find a pairwise key for it.
        let ogm = signed_ogm_bytes(&mut member, mac(2), 1);
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );

        // An attacker with no credential, on a different interface: broadcast
        // destination, mac(2)'s address spoofed as the source, and no directed
        // trailer whatsoever.
        let hdr = wayfinder::batman::wire::BatmanNextHopChallengePacket {
            packet_type: BatmanPacketType::NextHopChallenge.as_u8(),
            version: BATMAN_VERSION,
        };
        let mut body = hdr.as_bytes().to_vec();
        body.extend_from_slice(&[0xCD; wayfinder::auth::CHALLENGE_NONCE_LEN]);
        let forged = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &body);

        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            1,
            LinkFrame::ref_from_bytes(&forged).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        assert!(
            sink.mesh.is_empty(),
            "an unauthenticated broadcast-addressed challenge must not be answered"
        );
    }

    /// The response arm carries the same guard, and there it protects the
    /// proof itself rather than just cost.
    ///
    /// A response's freshness rests on two things: the nonce inside it, and the
    /// pairwise trailer `strip_directed` checks on the way in — the trailer's
    /// replay counter is what stops a captured response being re-credited
    /// later, the replay `red_team.py::attack_challenge_response_replay` covers
    /// on the directed path. `required_proof` now demands that trailer
    /// by sub-type, so a group link dst no longer skips the check; this guard
    /// is the independent second check keyed on the address instead, so
    /// crediting a proof takes *both* to regress.
    #[test]
    fn a_broadcast_addressed_response_cannot_credit_a_proof() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut member = member_auth(&authority, 2, mac(2));

        // Mutual verification, so each side holds the other's pairwise key.
        let ogm = signed_ogm_bytes(&mut member, mac(2), 1);
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        let router_ogm = signed_ogm_bytes(router.auth_mut().unwrap(), mac(1), 1);
        assert_eq!(member.verify_ogm(&router_ogm), OgmVerdict::Verified);

        // The router challenges mac(2) for real, and mac(2) answers for real.
        let mut chal_buf = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let (_, challenge) = router
            .poll_challenge(Duration::ZERO, &mut chal_buf)
            .expect("mac(2) is a live candidate next hop");
        let hdr_len = core::mem::size_of::<wayfinder::batman::wire::BatmanNextHopChallengePacket>();
        let nonce = challenge.payload[hdr_len..].to_vec();
        let tag = member
            .answer_challenge(mac(1), &nonce)
            .expect("the router is a live neighbor of mac(2)");

        // An attacker with no key relays those genuine response bytes with a
        // broadcast destination, so no pairwise trailer is ever demanded.
        let rsp_hdr = wayfinder::batman::wire::BatmanNextHopResponsePacket {
            packet_type: BatmanPacketType::NextHopResponse.as_u8(),
            version: BATMAN_VERSION,
        };
        let mut body = rsp_hdr.as_bytes().to_vec();
        body.extend_from_slice(&tag);
        let forged = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &body);

        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            1,
            LinkFrame::ref_from_bytes(&forged).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        assert!(
            !router.proof_current(Duration::ZERO, mac(2)),
            "a proof must never be credited from a frame that was never \
             pairwise-authenticated"
        );
    }

    /// A due renewal is emitted with [`Egress::Auto`], so the router resolves
    /// which interface carries it — the same treatment a reachability probe
    /// gets, and for the same reason: the frame is addressed to one next hop
    /// and must travel the path the router would actually pick.
    ///
    /// One per call and never a burst. This runs from a shell's periodic arm,
    /// and a board that slept through several intervals must not wake and spend
    /// a duty-cycled radio's airtime asking the same question three times.
    #[test]
    fn poll_due_renewal_emits_the_routers_due_request() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);
        // A renewal is a directed frame, so it takes the *proven* next hop —
        // the same gate a forwarded unicast clears.
        prove_peer(&mut router, &mut peer);
        router
            .auth_mut()
            .unwrap()
            .set_renewal_authority(Some(&Keypair::from_seed(&[2; 32]).ed_pubkey()));
        // `member_auth` certifies to 1000 from 0, so 800 is inside the last
        // quarter: the only window a renewal is ever attempted from.
        router.set_auth_time(Duration::ZERO, wayfinder::wayfinder_auth::Clocked::At(800));

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        poll_due_renewal(&mut router, Duration::ZERO, &mut tx, &mut sink);

        assert_eq!(sink.mesh.len(), 1, "one request, not a burst");
        assert_eq!(sink.mesh[0].egress, Egress::Auto);
        assert_eq!(sink.mesh[0].payload[0], BatmanPacketType::RenewReq.as_u8());

        let mut sink = CaptureSink::default();
        poll_due_renewal(&mut router, Duration::ZERO, &mut tx, &mut sink);
        assert!(sink.mesh.is_empty(), "and the poll is paced, not per-wake");
    }

    /// A challenge must not go out a link whose data gate is closed.
    ///
    /// `poll_due_challenges` emits with `Egress::Iface`, and `plan_dispatch`
    /// deliberately does not re-gate that variant (the OGM path already
    /// consulted `tx_ogm` before staging). So unless this loop consults the
    /// gate itself, nothing does — and a link configured `tx_data: false`
    /// transmits a challenge per unproven neighbor per refresh interval, which
    /// on a duty-cycle-limited LoRa link is exactly the airtime the operator
    /// turned the gate off to reclaim.
    #[test]
    fn a_challenge_skips_a_link_whose_data_gate_is_closed() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut member = member_auth(&authority, 2, mac(2));

        // Two interfaces; interface 1 carries OGMs but never data.
        router.set_link_features(0, wayfinder::features::LinkFeatures::default());
        router.set_link_features(
            1,
            wayfinder::features::LinkFeatures {
                tx_data: false,
                ..Default::default()
            },
        );

        // mac(2) becomes a known, verified candidate next hop on interface 0.
        let ogm = signed_ogm_bytes(&mut member, mac(2), 1);
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );

        let mut sink = CaptureSink::default();
        poll_due_challenges(&mut router, Duration::ZERO, &mut tx, &mut sink);

        assert!(
            !sink.mesh.is_empty(),
            "the candidate is challenged on the link that may carry data"
        );
        assert!(
            sink.mesh.iter().all(|f| f.egress == Egress::Iface(0)),
            "no challenge may go out interface 1, whose data gate is closed"
        );
    }

    /// The first challenge goes only to the fastest link, so that is where the
    /// neighbour answers and its traffic goes; one that goes unanswered is
    /// retried everywhere, so a neighbour only the slow link reaches is still
    /// proven (design 52 §4).
    #[test]
    fn a_challenge_tries_the_fastest_link_before_every_link() {
        use wayfinder::link::LinkSpeed;

        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut member = member_auth(&authority, 2, mac(2));
        for (idx, speed) in [LinkSpeed::Slow, LinkSpeed::Fast].into_iter().enumerate() {
            router.set_link_features(idx, wayfinder::features::LinkFeatures::default());
            router.set_link_speed(idx, speed);
        }

        // Heard on the slow link only: where a frame arrived, which anyone can
        // forge, must not decide where the challenge goes.
        let ogm = signed_ogm_bytes(&mut member, mac(2), 1);
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut CaptureSink::default(),
        );

        let mut challenged_on = |now| {
            let mut sink = CaptureSink::default();
            poll_due_challenges(&mut router, now, &mut tx, &mut sink);
            sink.mesh.iter().map(|f| f.egress).collect::<Vec<_>>()
        };
        assert_eq!(challenged_on(Duration::ZERO), vec![Egress::Iface(1)]);
        assert_eq!(
            challenged_on(Duration::from_secs(60)),
            vec![Egress::Iface(0), Egress::Iface(1)]
        );
    }

    // ── the pairwise trailer is required by sub-type, not by link dst ──────

    /// A non-broadcast group MAC (I/G bit set), an IPv4-multicast-derived
    /// address. Distinct from [`Mac::BROADCAST`] so a test can show the rule
    /// turns on the *multicast bit*, not on the all-ones address specifically.
    fn group_mac() -> Mac {
        Mac([0x01, 0x00, 0x5E, 0x00, 0x00, 0x2A])
    }

    /// The bytes of a `Unicast` packet routed toward `dest`, carrying `body`.
    fn unicast_bytes(dest: Mac, body: &[u8]) -> Vec<u8> {
        let hdr = wayfinder::batman::wire::BatmanUnicastPacket {
            packet_type: BatmanPacketType::Unicast.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest,
        };
        let mut out = hdr.as_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    /// The bytes of an `Mcast` packet addressed to listener `dest`, carrying
    /// `body`.
    fn mcast_bytes(dest: Mac, body: &[u8]) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let n = wayfinder::batman::wire::write_mcast(
            50,
            wayfinder::batman::wire::McastAuthForm::Tag,
            &[dest],
            body,
            &mut buf,
        )
        .expect("one destination fits");
        buf[..n].to_vec()
    }

    /// A router at `mac(1)` with auth on that has verified `mac(2)` as a live
    /// neighbor, plus that peer's own `OgmAuth`. Mutual, so either side can tag
    /// a directed frame to the other — which is what makes an untagged frame in
    /// these tests refused for want of a *tag* rather than for want of a key.
    fn router_with_verified_peer(authority: &Authority) -> (CentralRouter, OgmAuth) {
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(authority, 1, mac(1)));
        let mut peer = member_auth(authority, 2, mac(2));

        // Through `handle_mesh_frame`, not straight into `verify_ogm`: the
        // engine has to learn `mac(2)` as an originator too, or it is never a
        // candidate next hop for the tests that go on to route through it.
        let ogm = signed_ogm_bytes(&mut peer, mac(2), 1);
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        assert!(
            router.auth_mut().unwrap().neighbor_cert(mac(2)).is_some(),
            "the peer's OGM verified, so its pairwise key is cached"
        );

        let router_ogm = signed_ogm_bytes(router.auth_mut().unwrap(), mac(1), 1);
        assert_eq!(peer.verify_ogm(&router_ogm), OgmVerdict::Verified);
        (router, peer)
    }

    /// Walk `peer` through a real next-hop challenge/response so the router
    /// will actually *route* through it: with auth on, `next_hop` skips any
    /// relay that has not proven itself, so a test about forwarding has to
    /// clear that gate first.
    ///
    /// Driven end to end (rather than poked into the engine, which is private
    /// to `wayfinder` anyway) because the response is itself one of the
    /// directed sub-types this change now demands a trailer on — so this
    /// doubles as coverage that an honest proof exchange still completes.
    fn prove_peer(router: &mut CentralRouter, peer: &mut OgmAuth) {
        use wayfinder::batman::wire::BatmanNextHopResponsePacket;

        // A neighbour's first answer only starts its delivery count (design 36
        // §4.4). The second, below, is the one that is credited.
        let auth = router.auth_mut().expect("auth is on");
        let nonce = auth.issue_challenge(mac(2)).expect("a live neighbour");
        let first = peer.answer_challenge(mac(1), &nonce).expect("live");
        assert!(!auth.verify_challenge_response(mac(2), &first));

        let mut chal = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let (target, challenge) = router
            .poll_challenge(Duration::ZERO, &mut chal)
            .expect("mac(2) is a live candidate next hop");
        assert_eq!(target, mac(2));
        let hdr_len = core::mem::size_of::<BatmanNextHopChallengePacket>();
        let nonce = challenge.payload[hdr_len..].to_vec();
        let tag = peer
            .answer_challenge(mac(1), &nonce)
            .expect("the router is a live neighbor of mac(2)");

        let rsp = BatmanNextHopResponsePacket {
            packet_type: BatmanPacketType::NextHopResponse.as_u8(),
            version: BATMAN_VERSION,
        };
        let mut inner = rsp.as_bytes().to_vec();
        inner.extend_from_slice(&tag);
        let mut body = inner.clone();
        body.resize(inner.len() + DIRECTED_TRAILER_LEN, 0);
        let (f, trailer) = body.split_at_mut(inner.len());
        peer.tag_directed(mac(1), f, trailer).expect("peer tags");

        let link = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &body);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        assert!(
            router.proof_current(Duration::ZERO, mac(2)),
            "a genuine, pairwise-tagged proof response must still be credited"
        );
    }

    /// Plan a tagged unicast to the proven neighbour `mac(2)` over one
    /// interface, returning how many interfaces the plan targets.
    fn plan_unicast_to_peer(router: &mut CentralRouter) -> usize {
        let payload = unicast_bytes(mac(2), b"data");
        let mut buf = payload.clone();
        buf.resize(payload.len() + DIRECTED_TRAILER_LEN, 0);
        plan_dispatch(
            router,
            Duration::ZERO,
            mac(2),
            DEFAULT_BATMAN_ETHER_TYPE,
            Egress::Auto,
            payload.len(),
            &mut buf,
            &[None],
        )
        .expect("a proven neighbour has a key, so the frame is tagged")
        .targets()
        .iter()
        .count()
    }

    /// The frames design 36 has said were sent to `mac(2)`.
    fn sent_to_peer(router: &mut CentralRouter) -> u32 {
        router
            .auth_mut()
            .unwrap()
            .delivery_counts(mac(2))
            .map_or(0, |c| c.sent)
    }

    /// A tagged directed frame with an interface to go out on counts once as
    /// sent toward its next hop (design 36 §4.2).
    #[test]
    fn a_dispatched_directed_frame_counts_as_sent_once() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);
        prove_peer(&mut router, &mut peer);
        let before = sent_to_peer(&mut router);

        assert_eq!(plan_unicast_to_peer(&mut router), 1);
        assert_eq!(sent_to_peer(&mut router), before + 1);
    }

    /// A tagged frame the transmit gate then drops was never sent toward
    /// anyone, so it must not count as sent and lost (design 36 §5.4, test
    /// 10). Counting it would fail an honest neighbour for this node's own
    /// configuration.
    #[test]
    fn a_directed_frame_dropped_on_the_transmit_gate_is_not_counted() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);
        prove_peer(&mut router, &mut peer);
        router.set_link_features(
            0,
            wayfinder::features::LinkFeatures {
                tx_data: false,
                ..Default::default()
            },
        );
        let before = sent_to_peer(&mut router);

        assert_eq!(plan_unicast_to_peer(&mut router), 0, "gated off");
        assert_eq!(sent_to_peer(&mut router), before);
    }

    /// The same for a frame with no route: tagged, then planned to nowhere.
    #[test]
    fn a_directed_frame_with_no_route_is_not_counted() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        // The peer's OGM goes straight to auth, not through the engine: its
        // key is cached (so the frame is tagged), but the engine never learned
        // it as an originator, so there is no route to it.
        let mut router = CentralRouter::new(mac(1));
        router.set_auth(member_auth(&authority, 1, mac(1)));
        let mut peer = member_auth(&authority, 2, mac(2));
        let ogm = signed_ogm_bytes(&mut peer, mac(2), 1);
        assert_eq!(
            router.auth_mut().unwrap().verify_ogm(&ogm),
            OgmVerdict::Verified
        );

        assert_eq!(plan_unicast_to_peer(&mut router), 0, "no route");
        assert_eq!(sent_to_peer(&mut router), 0);
    }

    /// The proof requirement is a property of the BATMAN sub-type: every
    /// packet routed toward an inner `dest` needs one; every one-to-many or
    /// self-authenticating packet cannot have one.
    ///
    /// `NextHopResponse` is the one point-to-point sub-type that is not
    /// [`Tag`](RequiredProof::Tag), and the difference is *only* in how
    /// freshness is judged — it carries the same pairwise trailer, which is
    /// asserted here rather than left to the reader, since a sub-type that
    /// stopped carrying one would be an unauthenticated hole.
    #[test]
    fn required_proof_is_decided_by_sub_type() {
        for t in [
            BatmanPacketType::Unicast,
            BatmanPacketType::EchoRequest,
            BatmanPacketType::EchoReply,
            BatmanPacketType::NextHopChallenge,
            // Renewal is point-to-point *and* self-authenticating, and unlike
            // `CertReq` it still requires a tag. The cert-control exemption
            // exists because lazy distribution is what *supplies* the pairwise
            // keys a tag needs, so gating it would deadlock bootstrap. A node
            // renewing is by definition already holding a valid certificate and
            // routing authenticated (design 24 §2.2), so it has those keys —
            // which makes the exemption pure cost here: it would let a
            // credential-less on-link party put renewal traffic into the mesh
            // for the authority to spend verification on.
            BatmanPacketType::RenewReq,
            BatmanPacketType::RenewReply,
            // Design 46: routed hop by hop like a unicast. The tag two of them
            // carry is end to end, and does not stand in for this one.
            BatmanPacketType::UnicastTracked,
            BatmanPacketType::UnicastTrackedOpen,
            BatmanPacketType::DeliveryReport,
            BatmanPacketType::DeliveryReportOpen,
        ] {
            assert_eq!(
                required_proof(&[t.as_u8(), 0xff]),
                RequiredProof::Tag,
                "{t:?} is point-to-point and must carry a pairwise trailer"
            );
        }
        let response = required_proof(&[BatmanPacketType::NextHopResponse.as_u8(), 0xff]);
        assert_eq!(
            response,
            RequiredProof::NonceTag,
            "a proof response takes its freshness from the nonce it answers"
        );
        assert_eq!(
            response.trailer_len(),
            RequiredProof::Tag.trailer_len(),
            "it is still pairwise-tagged: same trailer, only the replay rule differs"
        );
        for t in [
            BatmanPacketType::Ogm,
            BatmanPacketType::Bcast,
            BatmanPacketType::Keepalive,
            BatmanPacketType::CertReq,
            BatmanPacketType::CertReply,
        ] {
            assert_eq!(
                required_proof(&[t.as_u8(), 0xff]),
                RequiredProof::None,
                "{t:?} carries its own signature, or none at all"
            );
        }
        // Fail closed on what this build cannot classify: an unrecognised
        // sub-type is routed by destination like a directed frame, and an empty
        // payload is malformed either way.
        assert_eq!(required_proof(&[0xEE]), RequiredProof::Tag);
        assert_eq!(required_proof(&[]), RequiredProof::Tag);
    }

    /// **`Mcast` is the one sub-type with a choice of proof, and no value of
    /// the field that selects it reaches an unauthenticated path.**
    ///
    /// The `form` byte is attacker-chosen like every other header byte. That is
    /// safe only because both defined values are proofs and everything else is
    /// a drop — flipping it chooses the check a forger fails, never whether
    /// there is one. `8ab9285`'s bug was not that an attacker picked the
    /// branch, but that one branch was no check at all.
    #[test]
    fn every_multicast_auth_form_demands_a_proof() {
        let mcast = |form: u8| {
            let mut p = [BatmanPacketType::Mcast.as_u8(), 0, 50, 1, form];
            p[4] = form;
            required_proof(&p)
        };

        assert_eq!(mcast(McastAuthForm::Tag.as_u8()), RequiredProof::Tag);
        assert_eq!(
            mcast(McastAuthForm::Signature.as_u8()),
            RequiredProof::Fanout
        );
        for form in [0u8, 3, 4, 128, 255] {
            assert_eq!(
                mcast(form),
                RequiredProof::Drop,
                "form {form} names no proof, so the frame is dropped"
            );
        }
        // A multicast header too short to hold the form byte names no proof
        // either, and is not guessed at.
        assert_eq!(
            required_proof(&[BatmanPacketType::Mcast.as_u8(), 0, 50, 1]),
            RequiredProof::Drop
        );
    }

    /// **A verified fan-out frame is stripped of its whole trailer.**
    ///
    /// The fan-out trailer is 72 bytes, not the pairwise 24. Stripping the
    /// shorter of the two leaves 48 bytes of signature attached to the frame
    /// the engine then routes — and since a fan-out frame is delivered locally
    /// and never forwarded, those bytes go straight to the host device on the
    /// end of its payload.
    #[test]
    fn strip_directed_removes_the_whole_fanout_trailer() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);

        // A fan-out multicast from the verified peer, signed the way the
        // driver signs one.
        let mut body = [0u8; 256];
        let n = wayfinder::batman::wire::write_mcast(
            50,
            McastAuthForm::Signature,
            &[mac(1)],
            b"INNER-PAYLOAD",
            &mut body,
        )
        .unwrap();
        let mut trailer = [0u8; wayfinder::auth::FANOUT_TRAILER_LEN];
        peer.sign_fanout(&body[..n], &mut trailer).expect("sign");

        let mut payload = body[..n].to_vec();
        payload.extend_from_slice(&trailer);
        let link = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &payload);

        let stripped = strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap())
            .expect("a correctly signed fan-out frame must verify");

        assert_eq!(
            stripped.payload.len(),
            n,
            "the whole 72-byte fan-out trailer must come off, not the 24-byte one"
        );
        let view = wayfinder::batman::wire::McastPacketView::parse(&stripped.payload)
            .expect("the stripped frame still parses");
        assert_eq!(
            view.inner, b"INNER-PAYLOAD",
            "no signature bytes may survive on the end of the inner frame"
        );
    }

    /// **Only groups whose destination *is* their next hop may merge.**
    ///
    /// Merging discards the per-next-hop grouping — one list serves the whole
    /// audience — so a receiver that still had to forward could not tell which
    /// remaining destinations were its to carry and which had already reached a
    /// neighbour beside it. Since a merged frame is also never forwarded, a
    /// destination sitting *behind* its next hop would simply never arrive.
    ///
    /// This is the rule that turned 2293 radio transmissions into one, and
    /// deleting it left the whole suite green: the only topology that reached
    /// the merge had every group terminal already, so the restriction was
    /// vacuous there. This drives `flush_mcast_groups` directly with a mixed
    /// set, which is the case that distinguishes them.
    #[test]
    fn only_terminal_groups_collapse_onto_a_fan_out_medium() {
        let mut router = CentralRouter::new(mac(1));
        // Two neighbours on interface 0: mac(2) reachable directly, and mac(3)
        // which relays for mac(9) behind it.
        for (orig, via) in [(mac(2), mac(2)), (mac(3), mac(3)), (mac(9), mac(3))] {
            let ogm = bare_ogm_bytes(orig, 1, 50);
            let link = frame_bytes(mac(1), via, DEFAULT_BATMAN_ETHER_TYPE, &ogm);
            let mut tx = [0u8; 512];
            let mut sink = CaptureSink::default();
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        }

        // One terminal group (mac(2) is its own destination) and one that is
        // not (mac(9) sits behind mac(3)).
        let mut terminal: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = terminal.push(mac(2));
        let mut behind: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = behind.push(mac(9));
        let groups = [(mac(2), terminal), (mac(3), behind)];

        let mut tx = [0u8; 512];
        let mut sink = CaptureSink::default();
        flush_mcast_groups(
            &mut router,
            Duration::ZERO,
            &groups,
            49,
            b"INNER",
            &[Some(fan_out(
                2,
                wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN,
            ))],
            &mut tx,
            &mut sink,
        );

        // Both groups go out as their own directed, tag-form frame. Merging
        // them would produce a single broadcast `Signature` frame — which
        // mac(3) would deliver-and-not-forward, so mac(9) would never receive.
        assert_eq!(sink.mesh.len(), 2, "a non-terminal group must not merge");
        for f in &sink.mesh {
            assert_ne!(f.dst, Mac::BROADCAST, "no collapsed frame here");
            let view = wayfinder::batman::wire::McastPacketView::parse(&f.payload).unwrap();
            assert_eq!(view.form, McastAuthForm::Tag);
        }
    }

    /// The companion: two *terminal* groups on the same fan-out interface do
    /// collapse, into one broadcast signature-form frame naming both.
    #[test]
    fn two_terminal_groups_collapse_into_one_frame() {
        let mut router = CentralRouter::new(mac(1));
        for orig in [mac(2), mac(3)] {
            let ogm = bare_ogm_bytes(orig, 1, 50);
            let link = frame_bytes(mac(1), orig, DEFAULT_BATMAN_ETHER_TYPE, &ogm);
            let mut tx = [0u8; 512];
            let mut sink = CaptureSink::default();
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        }

        let mut a: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = a.push(mac(2));
        let mut b: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = b.push(mac(3));
        let groups = [(mac(2), a), (mac(3), b)];

        let mut tx = [0u8; 512];
        let mut sink = CaptureSink::default();
        flush_mcast_groups(
            &mut router,
            Duration::ZERO,
            &groups,
            49,
            b"INNER",
            &[Some(fan_out(
                2,
                wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN,
            ))],
            &mut tx,
            &mut sink,
        );

        assert_eq!(
            sink.mesh.len(),
            1,
            "two terminal groups are one transmission"
        );
        assert_eq!(sink.mesh[0].dst, Mac::BROADCAST);
        let view = wayfinder::batman::wire::McastPacketView::parse(&sink.mesh[0].payload).unwrap();
        assert_eq!(view.form, McastAuthForm::Signature);
        assert_eq!(view.dests.len(), 2);
        assert_eq!(view.inner, b"INNER");
    }

    /// A merged multicast is not checked again in `plan_dispatch`, so a link's
    /// lowest class (design 72 §3.2) is checked before the merge. An unmarked
    /// frame is not merged onto an `urgent` link; its directed copies take the
    /// gate in `plan_dispatch` instead.
    #[test]
    fn an_unmarked_multicast_is_not_merged_onto_an_urgent_link() {
        let mut router = CentralRouter::new(mac(1));
        router.set_link_features(
            0,
            wayfinder::features::LinkFeatures {
                tx_priority_min: Some(wayfinder::class::TrafficClass::Urgent),
                ..Default::default()
            },
        );
        for orig in [mac(2), mac(3)] {
            let ogm = bare_ogm_bytes(orig, 1, 50);
            let link = frame_bytes(mac(1), orig, DEFAULT_BATMAN_ETHER_TYPE, &ogm);
            let mut tx = [0u8; 512];
            let mut sink = CaptureSink::default();
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        }
        let mut a: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = a.push(mac(2));
        let mut b: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = b.push(mac(3));
        let groups = [(mac(2), a), (mac(3), b)];

        let mut tx = [0u8; 512];
        let mut sink = CaptureSink::default();
        flush_mcast_groups(
            &mut router,
            Duration::ZERO,
            &groups,
            49,
            b"INNER",
            &[Some(fan_out(
                2,
                wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN,
            ))],
            &mut tx,
            &mut sink,
        );

        assert_eq!(sink.mesh.len(), 2, "one directed copy per group");
        assert!(sink.mesh.iter().all(|f| f.dst != Mac::BROADCAST));
    }

    /// Below the medium's crossover a single group is *not* collapsed: one
    /// directed copy is both cheaper and more precise than waking every peer.
    #[test]
    fn a_single_group_stays_directed_below_the_crossover() {
        let mut router = CentralRouter::new(mac(1));
        let ogm = bare_ogm_bytes(mac(2), 1, 50);
        let link = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; 512];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );

        let mut only: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = only.push(mac(2));
        let groups = [(mac(2), only)];

        let mut tx = [0u8; 512];
        let mut sink = CaptureSink::default();
        flush_mcast_groups(
            &mut router,
            Duration::ZERO,
            &groups,
            49,
            b"INNER",
            &[Some(fan_out(
                2,
                wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN,
            ))],
            &mut tx,
            &mut sink,
        );

        assert_eq!(sink.mesh.len(), 1);
        assert_eq!(sink.mesh[0].dst, mac(2), "addressed, not broadcast");
    }

    /// A router on `mac(1)` with `mac(2)` and `mac(3)` as direct neighbours on
    /// interface 0, so both are terminal groups for a multicast to them.
    fn router_with_two_neighbours() -> CentralRouter {
        let mut router = CentralRouter::new(mac(1));
        for orig in [mac(2), mac(3)] {
            let ogm = bare_ogm_bytes(orig, 1, 50);
            let link = frame_bytes(mac(1), orig, DEFAULT_BATMAN_ETHER_TYPE, &ogm);
            let mut tx = [0u8; 512];
            let mut sink = CaptureSink::default();
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        }
        router
    }

    /// The two terminal groups `router_with_two_neighbours` sets up.
    fn two_terminal_groups() -> [(Mac, HVec<Mac, MAX_MCAST_DESTS>); 2] {
        let mut a: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = a.push(mac(2));
        let mut b: HVec<Mac, MAX_MCAST_DESTS> = HVec::new();
        let _ = b.push(mac(3));
        [(mac(2), a), (mac(3), b)]
    }

    /// Flush the two terminal groups with `inner` behind a fan-out link of the
    /// given cap, returning what the sink received.
    fn flush_two(router: &mut CentralRouter, inner: &[u8], fan: Option<FanOut>) -> CaptureSink {
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        flush_mcast_groups(
            router,
            Duration::ZERO,
            &two_terminal_groups(),
            49,
            inner,
            &[fan],
            &mut tx,
            &mut sink,
        );
        sink
    }

    /// **A merge must not produce a frame the link cannot carry.** A merged
    /// frame's destination list is the union, so it is 6 bytes per extra peer
    /// longer than any one directed copy. On a small-MTU radio that opens a
    /// window of payload sizes where each copy fits and the merge does not —
    /// and a refused merge loses *every* listener, since the groups it covers
    /// get no directed copy. The link's cap is set here to exactly one
    /// directed copy, so the copies must win.
    #[test]
    fn a_merge_past_the_link_cap_keeps_the_directed_copies() {
        let inner = [0x5Au8; 400];
        let mut router = router_with_two_neighbours();
        let unmerged = flush_two(&mut router, &inner, None);
        assert_eq!(unmerged.mesh.len(), 2);
        let directed_frame = LINK_FRAME_HEADER_LEN + unmerged.mesh[0].payload.len();

        let capped = flush_two(&mut router, &inner, Some(fan_out(2, directed_frame)));
        assert_eq!(capped.mesh.len(), 2, "both peers keep a directed copy");
        assert!(capped.mesh.iter().all(|f| f.dst != Mac::BROADCAST));

        // And the control: with room for the union, the same groups merge.
        let roomy = flush_two(&mut router, &inner, Some(fan_out(2, directed_frame + 6)));
        assert_eq!(roomy.mesh.len(), 1, "a merge that fits still happens");
    }

    /// The same window on an authenticated node is 48 bytes wider: a merged
    /// frame carries a signature trailer where a directed copy carries a
    /// pairwise tag, so the rule reserves the signature's room when auth is on
    /// and nothing when it is off. Tested on the rule itself, because a merge
    /// in the authenticated posture needs verified neighbours to reach at all.
    #[test]
    fn a_merged_frame_reserves_the_signature_trailer_only_with_auth() {
        let payload = 400;
        let exact = LINK_FRAME_HEADER_LEN + payload;
        assert!(merged_frame_fits(payload, false, false, exact));
        assert!(!merged_frame_fits(payload, false, false, exact - 1));
        assert!(!merged_frame_fits(payload, true, false, exact));
        assert!(!merged_frame_fits(
            payload,
            true,
            false,
            exact + DIRECTED_TRAILER_LEN
        ));
        assert!(merged_frame_fits(
            payload,
            true,
            false,
            exact + FANOUT_TRAILER_LEN
        ));
    }

    /// A `Unicast` carried under a *group* link-layer dst still has to prove
    /// itself.
    ///
    /// This is the ingress half of the group-link-dst bypass. `handle_unicast`
    /// decides local delivery from the *inner* `BatmanUnicastPacket.dest`,
    /// while the trailer check used to key on `frame.dst.is_multicast()` — so
    /// an outsider could aim the inner dest at a member, wear a group MAC on
    /// the link, and skip authentication entirely.
    #[test]
    fn strip_directed_drops_a_group_addressed_unicast_without_a_tag() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        // Eve — `mac(9)`, no credential — aims the inner dest at the router.
        let payload = unicast_bytes(mac(1), b"UNI-VIA-MCAST-DST");
        for dst in [group_mac(), Mac::BROADCAST] {
            let link = frame_bytes(dst, mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
            assert!(
                strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap()).is_none(),
                "an untagged unicast under link dst {dst:?} must be dropped"
            );
        }
    }

    /// The same for `Mcast`, which `handle_mcast` routes by its inner `dest`
    /// exactly the way a unicast is routed.
    #[test]
    fn strip_directed_drops_a_group_addressed_mcast_without_a_tag() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        let payload = mcast_bytes(mac(1), b"MCAST-VIA-BCAST-DST");
        let link = frame_bytes(Mac::BROADCAST, mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        assert!(
            strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap()).is_none(),
            "an untagged mcast under a broadcast link dst must be dropped"
        );
    }

    /// The other half of the rule, and the one an over-eager fix would break: a
    /// genuinely flooded `Bcast` *cannot* carry a pairwise tag — the key is
    /// per-neighbor and the send is one-to-many — so it must still pass through
    /// untouched, with nothing stripped off its tail.
    #[test]
    fn strip_directed_still_passes_a_flooded_broadcast() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        let payload = [BatmanPacketType::Bcast.as_u8(), 5, 50, 0, 1, 2, 3];
        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        let frame = LinkFrame::ref_from_bytes(&link).unwrap();
        let out = strip_directed(&mut router, frame).expect("a flood is not pairwise-tagged");
        assert_eq!(out.as_bytes(), frame.as_bytes(), "nothing stripped");
    }

    /// End to end through `handle_mesh_frame`: the injected unicast never
    /// reaches the host device under *any* link dst, where before it did under
    /// a group one and did not under an honest one. That contrast is the whole
    /// finding — `red_team.py::attack_multicast_addressed_directed_delivery`
    /// makes the same measurement against a live node.
    #[test]
    fn a_group_addressed_unicast_is_never_delivered_locally() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        let payload = unicast_bytes(mac(1), b"INJECTED");
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        for dst in [group_mac(), Mac::BROADCAST, mac(1)] {
            let link = frame_bytes(dst, mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        }
        assert!(
            sink.local.is_empty(),
            "an outsider's untagged unicast must not reach the host device, \
             whatever link dst it wears"
        );
        assert!(sink.mesh.is_empty(), "and nothing is relayed on its behalf");
    }

    /// A relay (`mac(1)`) between two neighbours it has proved: `mac(2)`, its
    /// next hop to `mac(3)`, and `mac(4)`, which is returned so that a test can
    /// tag what it hands the relay.
    fn relay_between_members(authority: &Authority) -> (CentralRouter, OgmAuth) {
        let (mut router, mut peer) = router_with_verified_peer(authority);
        let mut third = member_auth(authority, 3, mac(3));
        prove_peer(&mut router, &mut peer);

        // `mac(3)`'s own signed OGM reaches the router over `mac(2)`, so the
        // router holds a route to `mac(3)` whose next hop is `mac(2)`.
        let ogm = signed_ogm_bytes(&mut third, mac(3), 7);
        let relayed = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&relayed).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );

        // A second neighbour, to hand the router a packet it may relay to
        // `mac(2)`: one from `mac(2)` itself would never be sent back there.
        let mut upstream = member_auth(authority, 4, mac(4));
        let ogm = signed_ogm_bytes(&mut upstream, mac(4), 1);
        let link = frame_bytes(Mac::BROADCAST, mac(4), DEFAULT_BATMAN_ETHER_TYPE, &ogm);
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut CaptureSink::default(),
        );
        let router_ogm = signed_ogm_bytes(router.auth_mut().unwrap(), mac(1), 2);
        assert_eq!(upstream.verify_ogm(&router_ogm), OgmVerdict::Verified);
        (router, upstream)
    }

    /// Only a member can make a relay think a packet came back (design 62 §3.3).
    ///
    /// The tag on every hop covers the TTL and its counter is good for once, so
    /// an outsider's copy of a recorded unicast never reaches the engine,
    /// whether its TTL is lowered or not.
    #[test]
    fn a_recorded_unicast_sent_again_does_not_look_like_a_loop() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut upstream) = relay_between_members(&authority);
        let mut tagged = |ttl: u8| {
            let mut body = unicast_bytes(mac(3), b"RECORDED");
            body[2] = ttl;
            let len = body.len();
            body.resize(len + DIRECTED_TRAILER_LEN, 0);
            let (f, trailer) = body.split_at_mut(len);
            upstream.tag_directed(mac(1), f, trailer).expect("tags");
            body
        };
        let recorded = tagged(50);
        let mut lowered = recorded.clone();
        lowered[2] = 47;
        let returned = tagged(47);
        let repeated = tagged(47);

        let mut hand_over = |body: &[u8]| {
            let link = frame_bytes(mac(1), mac(4), DEFAULT_BATMAN_ETHER_TYPE, body);
            let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
            let mut sink = CaptureSink::default();
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
            sink.mesh.len()
        };
        assert_eq!(hand_over(&recorded), 1, "the honest packet is relayed");
        assert_eq!(hand_over(&recorded), 0, "a plain replay is refused");
        assert_eq!(hand_over(&lowered), 0, "so is one with a lower TTL");
        // The first copy the relay believes to have come back is dropped, for
        // want of another path, and the next at that TTL goes on. So these two
        // tell a refused copy above from a believed one.
        assert_eq!(hand_over(&returned), 0, "a member's is the first believed");
        assert_eq!(hand_over(&repeated), 1, "and the one after it goes on");
    }

    /// The relay-laundering half, which is the worse one: a group-addressed
    /// unicast whose inner dest is a *third* node must not be forwarded,
    /// because forwarding is where this node stamps its own genuine pairwise
    /// tag onto content it never authenticated (`plan_dispatch` re-tags every
    /// directed frame it sends). A peer two hops from the attacker would
    /// otherwise accept the injection as authenticated member traffic.
    ///
    /// The tagged frame relayed first is the control: it proves the route and
    /// the forwarding path are live, so the attack's empty sink means *refused*
    /// rather than *unroutable*. Mirrors
    /// `red_team.py::attack_injected_directed_laundered_by_relay`.
    #[test]
    fn a_group_addressed_unicast_is_never_laundered_by_a_relay() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut upstream) = relay_between_members(&authority);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];

        // Control: the same packet, honestly addressed and genuinely tagged by
        // `mac(4)`, *is* relayed toward `mac(3)`.
        let inner = unicast_bytes(mac(3), b"HONEST");
        let mut body = inner.clone();
        body.resize(inner.len() + DIRECTED_TRAILER_LEN, 0);
        let (f, trailer) = body.split_at_mut(inner.len());
        upstream
            .tag_directed(mac(1), f, trailer)
            .expect("upstream tags");
        let honest = frame_bytes(mac(1), mac(4), DEFAULT_BATMAN_ETHER_TYPE, &body);
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&honest).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        assert_eq!(
            sink.mesh.len(),
            1,
            "control: a tagged unicast toward mac(3) is relayed"
        );

        // The attack: Eve's untagged copy, aimed at `mac(3)`, under a broadcast
        // link dst.
        let payload = unicast_bytes(mac(3), b"LAUNDERED");
        let link = frame_bytes(Mac::BROADCAST, mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        assert!(
            sink.mesh.is_empty(),
            "a relay must not re-tag content it never authenticated on ingress"
        );
    }

    /// The transmit side reads the same rule, so the two halves cannot drift: a
    /// `Unicast` staged against a group dst is *dropped* rather than emitted
    /// untagged. No honest path stages one — the point is that "directed" means
    /// the same thing on both sides, so a frame that would be refused on
    /// ingress is never produced on egress either.
    #[test]
    fn tag_directed_into_refuses_a_group_addressed_unicast() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        let body = unicast_bytes(mac(3), b"payload");
        let mut buf = body.clone();
        buf.resize(body.len() + DIRECTED_TRAILER_LEN, 0);
        assert!(
            tag_directed_into(
                &mut router,
                Duration::ZERO,
                Mac::BROADCAST,
                DEFAULT_BATMAN_ETHER_TYPE,
                body.len(),
                &mut buf,
            )
            .is_none(),
            "a directed sub-type with no taggable next hop is dropped, not sent \
             in the clear"
        );
    }

    /// And the converse on transmit, which is what keeps the honest broadcast
    /// paths working: a keep-alive addressed to the broadcast MAC goes out
    /// as-is, with no trailer appended.
    #[test]
    fn tag_directed_into_leaves_a_keepalive_untagged() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        let body = [BatmanPacketType::Keepalive.as_u8(), 5];
        let mut buf = body.to_vec();
        buf.resize(body.len() + DIRECTED_TRAILER_LEN, 0);
        assert_eq!(
            tag_directed_into(
                &mut router,
                Duration::ZERO,
                Mac::BROADCAST,
                DEFAULT_BATMAN_ETHER_TYPE,
                body.len(),
                &mut buf,
            ),
            Some(body.len()),
            "a keep-alive carries its own signature, not a pairwise tag"
        );
    }

    /// The bytes of an `EchoRequest` probe routed toward `dest`.
    fn echo_request_bytes(dest: Mac, orig: Mac) -> Vec<u8> {
        wayfinder::batman::wire::BatmanEchoPacket {
            packet_type: BatmanPacketType::EchoRequest.as_u8(),
            version: BATMAN_VERSION,
            ttl: 50,
            dest,
            orig,
            seqno: 1u16.to_be(),
            req_hops: 0,
            hops: 0,
        }
        .as_bytes()
        .to_vec()
    }

    /// An untagged `EchoRequest` under a group link dst is refused, so the ping
    /// data plane cannot be used as an unauthenticated reflection primitive.
    ///
    /// The ping suite in `wayfinder-test` runs entirely with auth *off*, where
    /// `strip_directed` short-circuits before the sub-type is ever consulted —
    /// so without this test the only thing standing behind
    /// `required_proof`'s claim about `EchoRequest`/`EchoReply` is the
    /// table test, and moving the pair to the exempt arm breaks nothing else in
    /// the workspace. An outsider that could get an echo answered would have a
    /// reflection primitive off any member MAC it has read off the air, which is
    /// exactly what the `NextHopChallenge` address guard exists to deny on the
    /// proof path.
    #[test]
    fn an_untagged_echo_request_is_never_answered() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        let payload = echo_request_bytes(mac(1), mac(9));
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        for dst in [group_mac(), Mac::BROADCAST, mac(1)] {
            let link = frame_bytes(dst, mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        }
        assert!(
            sink.mesh.is_empty(),
            "an outsider's untagged echo request must not be answered, \
             whatever link dst it wears"
        );
        assert!(sink.local.is_empty(), "and nothing is delivered locally");
    }

    /// A sub-type this build does not recognise is refused when untagged.
    ///
    /// Named for the behavior on purpose. The `None => true` fail-closed arm is
    /// otherwise covered only by accident, through two tests that use
    /// `[0xAA, ..]`/`[0xDE, ..]` as opaque filler and say nothing about
    /// sub-types — and this very change shows how that coverage evaporates: the
    /// four `[0x01, 0x02, 0x03]` payloads elsewhere in this file had to become
    /// real `Unicast` bytes, because `0x01` is `Ogm` and silently became exempt.
    /// The same tidying applied to `0xAA` would delete the fail-closed arm's
    /// only behavioral coverage without failing a thing.
    #[test]
    fn an_unrecognised_sub_type_is_refused_when_untagged() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, _peer) = router_with_verified_peer(&authority);

        // 0xEE is not a `BatmanPacketType` this build knows.
        let payload = [0xEEu8, 0x01, 0x02, 0x03];
        assert!(
            BatmanPacketType::from_u8(payload[0]).is_none(),
            "this test is meaningless if 0xEE ever becomes a known sub-type"
        );

        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        for dst in [group_mac(), Mac::BROADCAST, mac(1)] {
            let link = frame_bytes(dst, mac(9), DEFAULT_BATMAN_ETHER_TYPE, &payload);
            assert!(
                strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap()).is_none(),
                "an unrecognised sub-type must fail closed under link dst {dst:?}"
            );
            handle_mesh_frame(
                Duration::ZERO,
                &mut router,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &[],
                &mut sink,
            );
        }
        assert!(sink.local.is_empty(), "nothing delivered locally");
        assert!(sink.mesh.is_empty(), "and nothing relayed on its behalf");
    }

    /// The positive control for [`a_group_addressed_unicast_is_never_delivered_locally`]:
    /// a genuinely tagged unicast from a verified peer, aimed at this node, *is*
    /// delivered to the host device.
    ///
    /// Without it every `sink.local` assertion in this file is `is_empty()`, so
    /// a change that broke local delivery outright would leave the whole suite
    /// green while the negative tests went on "passing" for the wrong reason.
    #[test]
    fn a_tagged_unicast_from_a_verified_peer_is_delivered_locally() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);

        let inner = unicast_bytes(mac(1), b"HONEST-PAYLOAD");
        let mut body = inner.clone();
        body.resize(inner.len() + DIRECTED_TRAILER_LEN, 0);
        let (f, trailer) = body.split_at_mut(inner.len());
        peer.tag_directed(mac(1), f, trailer).expect("peer tags");

        let link = frame_bytes(mac(1), mac(2), DEFAULT_BATMAN_ETHER_TYPE, &body);
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        handle_mesh_frame(
            Duration::ZERO,
            &mut router,
            0,
            LinkFrame::ref_from_bytes(&link).unwrap(),
            LinkMetrics::default(),
            &mut tx,
            &[],
            &mut sink,
        );
        assert_eq!(sink.local.len(), 1, "the honest unicast is delivered");
        assert!(
            sink.local[0].ends_with(b"HONEST-PAYLOAD"),
            "and the trailer was stripped before delivery, not passed through"
        );
    }

    /// A *genuinely tagged* unicast is accepted even under a group link dst —
    /// the deliberate asymmetry with
    /// [`tag_directed_into_refuses_a_group_addressed_unicast`], recorded here so
    /// nobody "fixes" it.
    ///
    /// `strip_directed` is dst-blind by design, and `verify_directed` binds the
    /// tag to `(pairwise key, counter, src, frame)` — the link dst is *not* in
    /// the bound context. That is safe because the pairwise key is per-(sender,
    /// receiver): only the intended peer can verify the tag, so the other N-1
    /// nodes on the segment drop it and the sender gains nothing by shouting.
    ///
    /// The two obvious "fixes" are both worse. Rejecting on a group dst at
    /// ingress re-introduces a decision keyed on the attacker-chosen field this
    /// whole change exists to stop trusting; binding the dst into the tag is a
    /// wire-format change that buys nothing. Egress refuses to *produce* one
    /// only because no honest path stages one — that is a tightness check on
    /// ourselves, not a claim about what a peer may send.
    ///
    /// `strip_directed` *does* reject a dst naming another node outright, and
    /// that is not the same decision: a group dst is a real addressing mode an
    /// honest sender may use, while a third party's unicast address says the
    /// frame was handed to a different hop. Read against this test, the rule is
    /// "dst-blind among the addresses that could mean us", which is what
    /// `a_fanned_out_challenge_for_another_neighbor_raises_no_alarm` pins from
    /// the other side.
    #[test]
    fn a_tagged_unicast_is_accepted_even_under_a_group_link_dst() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let (mut router, mut peer) = router_with_verified_peer(&authority);

        let inner = unicast_bytes(mac(1), b"TAGGED-UNDER-GROUP");
        let mut body = inner.clone();
        body.resize(inner.len() + DIRECTED_TRAILER_LEN, 0);
        let (f, trailer) = body.split_at_mut(inner.len());
        peer.tag_directed(mac(1), f, trailer).expect("peer tags");

        let link = frame_bytes(Mac::BROADCAST, mac(2), DEFAULT_BATMAN_ETHER_TYPE, &body);
        let out = strip_directed(&mut router, LinkFrame::ref_from_bytes(&link).unwrap());
        assert!(
            out.is_some(),
            "the tag authenticates the frame; the link dst is not part of what it binds"
        );
        assert_eq!(
            out.unwrap().payload.len(),
            inner.len(),
            "and the trailer is stripped exactly as under a unicast dst"
        );
    }

    // --- design 45: an OGM fits the link it is built for -------------------

    /// BLE's declared frame cap (`blue`'s `MAX_REASSEMBLED_LEN`).
    const BLE_CAP: usize = 270;

    /// A router with `interfaces` armed interfaces and mesh auth installed,
    /// holding `revoked` freshly arrived revocations.
    fn signed_router(interfaces: usize, revoked: u8, lazy: bool) -> CentralRouter {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut router = CentralRouter::new(mac(2));
        for idx in 0..interfaces {
            router.configure_interface_ogm(
                idx,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::ZERO,
            );
        }
        router.set_auth(member_auth(&authority, 2, mac(2)));
        router.set_lazy_cert_distribution(lazy);
        for n in 0..revoked {
            assert!(
                router.ingest_revocation(&authority.revoke(mac(20 + n), 50, 1000), Duration::ZERO)
            );
        }
        router
    }

    /// `router` hears OGM number `seqno` of node 3 on every one of `interfaces`.
    /// Node 3 holds no revocation, so it lacks all of the router's.
    fn hear_a_neighbor(router: &mut CentralRouter, interfaces: usize, seqno: u32, now: Duration) {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        let mut peer = member_auth(&authority, 3, mac(3));
        let header = BatmanOgmPacket {
            packet_type: BatmanPacketType::Ogm.as_u8(),
            version: wayfinder::batman::wire::BATMAN_VERSION,
            // Not relayed, so the router sends only its own.
            ttl: 1,
            flags: 0,
            seqno: seqno.to_be(),
            orig: mac(3),
            reserved: 0,
            tq: 255,
            tvlv_len: 0,
        };
        let mut ogm = [0u8; 512];
        ogm[..core::mem::size_of::<BatmanOgmPacket>()].copy_from_slice(header.as_bytes());
        let len = peer
            .augment_ogm(0, &mut ogm, core::mem::size_of::<BatmanOgmPacket>())
            .expect("augment");
        let link = frame_bytes(
            Mac::BROADCAST,
            mac(3),
            DEFAULT_BATMAN_ETHER_TYPE,
            &ogm[..len],
        );
        let mut tx = [0u8; 1500];
        for idx in 0..interfaces {
            let frame = LinkFrame::ref_from_bytes(&link).unwrap();
            let _ = router.handle_frame(now, idx, frame, &mut tx, &mut ());
        }
    }

    /// Every OGM `router` emits in its first `secs` seconds under `caps`, with
    /// one neighbour on every interface that never takes a revocation in.
    fn ogms_for(router: &mut CentralRouter, caps: &[Option<FanOut>], secs: u64) -> Vec<Captured> {
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        for step in 0..secs * 10 {
            let now = Duration::from_millis(step * 100);
            if step % 10 == 0 {
                hear_a_neighbor(router, caps.len(), step as u32 + 1, now);
            }
            poll_due_ogms(router, now, caps, &mut tx, &mut sink);
        }
        sink.mesh
    }

    /// The addresses whose revocations `ogm` carries, in order.
    fn revocations_in(ogm: &Captured) -> Vec<Mac> {
        let tail = &ogm.payload[core::mem::size_of::<BatmanOgmPacket>()..];
        wayfinder::batman::wire::iter_tvlv(tail, wayfinder::batman::wire::TvlvType::Revoke)
            .map(|value| {
                let record = wayfinder_auth::RevocationRecord::ref_from_bytes(value).unwrap();
                Mac(record.node_mac)
            })
            .collect()
    }

    fn on(ogms: &[Captured], idx: usize) -> impl Iterator<Item = &Captured> {
        ogms.iter()
            .filter(move |ogm| ogm.egress == Egress::Iface(idx))
    }

    /// Full certificates leave no room for the record on a capped link, so every
    /// second OGM there gives up its certificate for one. An uncapped link
    /// carries both (wf-233).
    #[test]
    fn an_ogm_with_a_pending_revocation_fits_a_capped_link() {
        let mut router = signed_router(2, 1, false);
        let ogms = ogms_for(&mut router, &[None, Some(FanOut::broadcast(BLE_CAP))], 10);

        assert!(on(&ogms, 1).count() >= 5);
        for ogm in on(&ogms, 1) {
            assert!(LINK_FRAME_HEADER_LEN + ogm.payload.len() <= BLE_CAP);
        }
        let first: Vec<_> = on(&ogms, 1)
            .take(4)
            .map(|o| revocations_in(o).len())
            .collect();
        assert_eq!(first, [1, 0, 1, 0]);
        assert_eq!(revocations_in(on(&ogms, 0).next().unwrap()), [mac(20)]);
    }

    /// The certificate's fingerprint leaves room for one record, so the OGMs
    /// that have one carry one each, in turn.
    #[test]
    fn a_lazy_ogm_on_a_capped_link_carries_what_fits() {
        let mut router = signed_router(1, 2, true);
        let ogms = ogms_for(&mut router, &[Some(FanOut::broadcast(BLE_CAP))], 20);

        for ogm in &ogms {
            assert!(LINK_FRAME_HEADER_LEN + ogm.payload.len() <= BLE_CAP);
        }
        let carried: Vec<_> = ogms.iter().map(revocations_in).collect();
        let mut with_records = carried.iter().filter(|macs| !macs.is_empty());
        assert_eq!(with_records.next().unwrap(), &[mac(20)]);
        assert_eq!(with_records.next().unwrap(), &[mac(21)]);
    }

    /// Faster links share the flood budget, and must not spend it before a
    /// capped link has carried every record.
    #[test]
    fn every_record_crosses_a_capped_link_beside_a_fast_one() {
        for fast in [1, 3] {
            let mut router = signed_router(fast + 1, 4, true);
            let mut caps = std::vec![None; fast];
            caps.push(Some(FanOut::broadcast(BLE_CAP)));
            let ogms = ogms_for(&mut router, &caps, 30);

            for n in 20..24 {
                assert!(
                    on(&ogms, fast).any(|ogm| revocations_in(ogm).contains(&mac(n))),
                    "record {n} never crossed the capped link beside {fast} fast ones"
                );
            }
            // The flood still ends.
            assert_eq!(revocations_in(on(&ogms, fast).last().unwrap()), []);
        }
    }

    /// The engine writes the bare OGM unchecked, so a link too small for it is
    /// skipped, and its timer still advances (`ogms_for` would not return
    /// otherwise).
    #[test]
    fn a_cap_below_the_ogm_floor_emits_nothing_and_does_not_panic() {
        let mut router = signed_router(1, 0, false);
        let groups: Vec<Mac> = (0..16).map(|n| Mac([1, 0, 0x5e, 0, 0, n])).collect();
        router.set_local_mcast_groups(Duration::ZERO, &groups);

        assert_eq!(
            ogms_for(&mut router, &[Some(FanOut::broadcast(64))], 10),
            []
        );
        assert!(router.next_broadcast_after(Duration::from_millis(9_900)) > Duration::ZERO);
    }

    /// A Linux node's profile has room for 64 groups, more than a BLE frame does.
    /// What counts is how many it has joined.
    #[test]
    fn a_host_sized_router_is_heard_on_ble() {
        type HostRouter = wayfinder::router_for!(wayfinder::host);
        // A host-sized router does not fit a test thread's stack.
        std::thread::Builder::new()
            .stack_size(32 << 20)
            .spawn(|| {
                let mut router = std::boxed::Box::new(HostRouter::with_capacities(mac(2)));
                let i_min = Duration::from_secs(1);
                router.configure_interface_ogm(0, i_min, i_min, Duration::ZERO);
                let caps = [Some(FanOut::broadcast(BLE_CAP))];
                let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
                for (joined, heard) in [(0, true), (39, true), (40, false)] {
                    let groups: Vec<Mac> =
                        (0..joined).map(|n| Mac([1, 0, 0x5e, 0, 0, n])).collect();
                    router.set_local_mcast_groups(Duration::ZERO, &groups);
                    let mut sink = CaptureSink::default();
                    for s in 0..5 {
                        let now = Duration::from_secs(u64::from(joined) + s);
                        poll_due_ogms(&mut *router, now, &caps, &mut tx, &mut sink);
                    }
                    assert_eq!(!sink.mesh.is_empty(), heard, "{joined} groups");
                    for ogm in &sink.mesh {
                        assert!(LINK_FRAME_HEADER_LEN + ogm.payload.len() <= BLE_CAP);
                    }
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// No cap, and a cap as large as the buffer, change no byte.
    #[test]
    fn an_uncapped_interface_is_built_as_before() {
        let uncapped = ogms_for(&mut signed_router(1, 4, false), &[None], 10);
        let roomy = ogms_for(
            &mut signed_router(1, 4, false),
            &[Some(FanOut::broadcast(
                wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN,
            ))],
            10,
        );
        assert_eq!(revocations_in(&uncapped[0]).len(), 4);
        assert_eq!(uncapped, roomy);
    }

    /// What an OGM carries: the certificate or its fingerprint, and the groups or
    /// the mark that they were left out.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Carries {
        certificate: bool,
        groups: bool,
    }

    fn carries(ogm: &Captured) -> Carries {
        use wayfinder::batman::wire::TvlvType;
        use wayfinder::batman::wire::find_tvlv;
        use wayfinder::batman::wire::groups_left_out;
        let tail = &ogm.payload[core::mem::size_of::<BatmanOgmPacket>()..];
        let has = |record| find_tvlv(tail, record).is_some();
        assert_ne!(has(TvlvType::Cert), has(TvlvType::CertFp));
        assert!(!(has(TvlvType::Mcast) && groups_left_out(&ogm.payload)));
        Carries {
            certificate: has(TvlvType::Cert),
            groups: !groups_left_out(&ogm.payload),
        }
    }

    const WHOLE: Carries = Carries {
        certificate: true,
        groups: true,
    };
    const ONLY_CERTIFICATE: Carries = Carries {
        certificate: true,
        groups: false,
    };
    const ONLY_GROUPS: Carries = Carries {
        certificate: false,
        groups: true,
    };

    fn joined(groups: u8) -> Vec<Mac> {
        (0..groups).map(|n| Mac([1, 0, 0x5e, 0, 0, n])).collect()
    }

    /// With two joined groups a full-certificate OGM is over BLE's cap before
    /// anything is attached. It carries the certificate or the groups there, a
    /// good share of each, and both on a link with room.
    #[test]
    fn an_own_ogm_too_long_for_a_link_carries_the_certificate_or_the_groups() {
        for groups in [2, 16] {
            let mut router = signed_router(2, 0, false);
            router.set_local_mcast_groups(Duration::ZERO, &joined(groups));
            let ogms = ogms_for(&mut router, &[None, Some(FanOut::broadcast(BLE_CAP))], 40);

            assert!(on(&ogms, 0).all(|ogm| carries(ogm) == WHOLE));
            let mut certificates = 0;
            let on_ble: Vec<_> = on(&ogms, 1).collect();
            for ogm in &on_ble {
                assert!(LINK_FRAME_HEADER_LEN + ogm.payload.len() <= BLE_CAP);
                match carries(ogm) {
                    ONLY_CERTIFICATE => certificates += 1,
                    other => assert_eq!(other, ONLY_GROUPS),
                }
            }
            let share = certificates * 100 / on_ble.len();
            assert!((30..=70).contains(&share), "{share}% of {}", on_ble.len());
        }
    }

    /// With lazy certificates the few OGMs that carry one keep it, since all the
    /// others name the groups.
    #[test]
    fn a_lazy_announcement_too_long_for_a_link_keeps_the_certificate() {
        let mut router = signed_router(1, 0, true);
        router.set_local_mcast_groups(Duration::ZERO, &joined(4));
        let ogms = ogms_for(&mut router, &[Some(FanOut::broadcast(BLE_CAP))], 40);
        let got: Vec<_> = ogms.iter().map(carries).collect();
        assert_eq!(
            got[..4],
            [
                ONLY_CERTIFICATE,
                ONLY_CERTIFICATE,
                ONLY_CERTIFICATE,
                ONLY_GROUPS
            ]
        );
        assert!(
            got.iter()
                .all(|c| [ONLY_CERTIFICATE, ONLY_GROUPS].contains(c))
        );
    }

    /// From 10 groups on, a revocation has no room beside them even with the
    /// fingerprint. Every second OGM leaves them out for it, until every record
    /// has crossed (wf-anmm).
    #[test]
    fn a_revocation_crosses_a_capped_link_from_a_node_in_many_groups() {
        for (lazy, groups) in [(true, 10), (true, 16), (false, 16)] {
            let case = std::format!("lazy: {lazy}, {groups} groups");
            let mut router = signed_router(1, 2, lazy);
            router.set_local_mcast_groups(Duration::ZERO, &joined(groups));
            let ogms = ogms_for(&mut router, &[Some(FanOut::broadcast(BLE_CAP))], 40);

            for n in [20, 21] {
                assert!(ogms.iter().any(|o| revocations_in(o) == [mac(n)]), "{case}");
            }
            for pair in ogms.windows(2) {
                assert!(LINK_FRAME_HEADER_LEN + pair[0].payload.len() <= BLE_CAP);
                assert!(pair.iter().any(|o| revocations_in(o).is_empty()), "{case}");
            }
            assert!(ogms.iter().any(|o| carries(o).groups), "{case}");
        }
    }

    /// The address of a node in `groups` groups, and full-certificate OGMs of its.
    fn origin_in(groups: u8) -> (Mac, Vec<Captured>) {
        let mut origin = signed_router(1, 0, false);
        origin.set_local_mcast_groups(Duration::ZERO, &joined(groups));
        let sent = ogms_for(&mut origin, &[None], 20);
        assert!(sent.iter().all(|ogm| carries(ogm) == WHOLE));
        // Its certificate gives it this address.
        (origin.self_ident(), sent)
    }

    /// What a relay sends on an uncapped link and on BLE when it passes on the
    /// `nth` OGM of `origin`, and whether that OGM waited first.
    fn relayed(origin: &(Mac, Vec<Captured>), nth: usize, lazy: bool) -> (Vec<Captured>, bool) {
        let (origin_mac, sent) = origin;
        let mut relay = CentralRouter::new(mac(9));
        relay.set_lazy_cert_distribution(lazy);
        for idx in 0..2 {
            relay.configure_interface_ogm(
                idx,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::ZERO,
            );
        }
        relay.pace_refloods();
        let caps = [None, Some(FanOut::broadcast(BLE_CAP))];
        let mut tx = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let mut sink = CaptureSink::default();
        // Only a known neighbour that has echoed the relay's own OGM is relayed.
        let own = relay.poll(Duration::ZERO, 0, &mut tx).unwrap();
        let own = BatmanOgmPacket::read_from_prefix(own.payload).unwrap().0;
        relay.on_interface_emitted(0, Duration::ZERO);
        let echo = wayfinder::batman::wire::BatmanOgmEchoPacket {
            packet_type: BatmanPacketType::OgmEcho.as_u8(),
            version: wayfinder::batman::wire::BATMAN_VERSION,
            orig: mac(9),
            seqno: own.seqno,
        };
        for payload in [&sent[0].payload, echo.as_bytes(), &sent[nth].payload] {
            let link = frame_bytes(
                Mac::BROADCAST,
                *origin_mac,
                DEFAULT_BATMAN_ETHER_TYPE,
                payload,
            );
            handle_mesh_frame(
                Duration::ZERO,
                &mut relay,
                0,
                LinkFrame::ref_from_bytes(&link).unwrap(),
                LinkMetrics::default(),
                &mut tx,
                &caps,
                &mut sink,
            );
        }
        let is_ogm = |f: &Captured| f.payload[0] == BatmanPacketType::Ogm.as_u8();
        let waited = !sink.mesh.iter().any(is_ogm);
        poll_due_refloods(
            &mut relay,
            Duration::from_secs(1),
            &caps,
            &mut tx,
            &mut sink,
        );
        sink.mesh.retain(is_ogm);
        (sink.mesh, waited)
    }

    /// One group makes a relayed full-certificate OGM too long for BLE (wf-xw0d).
    /// The relay leaves out the certificate or the groups there, both for an OGM
    /// that waited and for one too long to wait. Both kinds verify: with the
    /// certificate at a node that never heard of the origin, and with the
    /// fingerprint at one that holds the certificate.
    #[test]
    fn a_relayed_ogm_too_long_for_a_link_carries_the_certificate_or_the_groups() {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        for (groups, waits) in [(1, true), (4, true), (5, false), (16, false)] {
            let origin = origin_in(groups);
            let mut far = member_auth(&authority, 3, mac(3));
            let mut certificates = 0;
            for nth in 1..=12 {
                let case = std::format!("{groups} groups, OGM {nth}");
                let (sent, waited) = relayed(&origin, nth, false);
                assert_eq!(waited, waits, "{case}");
                let elsewhere = if waits {
                    Egress::Iface(0)
                } else {
                    Egress::Auto
                };
                let whole: Vec<_> = sent.iter().filter(|f| f.egress == elsewhere).collect();
                assert_eq!(whole.len(), 1, "{case}");
                assert_eq!(carries(whole[0]), WHOLE, "{case}");

                let on_ble: Vec<_> = on(&sent, 1).collect();
                assert_eq!(on_ble.len(), 1, "{case}");
                assert!(LINK_FRAME_HEADER_LEN + on_ble[0].payload.len() <= BLE_CAP);
                let check = |far: &mut OgmAuth| {
                    let verdict = far.verify_ogm(&on_ble[0].payload);
                    assert_eq!(verdict, OgmVerdict::Verified, "{case}");
                };
                match carries(on_ble[0]) {
                    ONLY_CERTIFICATE => {
                        certificates += 1;
                        check(&mut member_auth(&authority, 3, mac(3)));
                    }
                    other => assert_eq!(other, ONLY_GROUPS, "{case}"),
                }
                assert_eq!(far.verify_ogm(&whole[0].payload), OgmVerdict::Verified);
                check(&mut far);
            }
            assert!((3..=9).contains(&certificates), "{certificates} of 12");
        }
    }

    /// What the relay itself does with its certificate says nothing about how
    /// often the origin sends one, so it takes turns all the same.
    #[test]
    fn a_lazy_relay_passes_on_the_groups_too() {
        let origin = origin_in(1);
        let kinds: Vec<_> = (1..=12)
            .map(|nth| carries(on(&relayed(&origin, nth, true).0, 1).next().unwrap()))
            .collect();
        assert!(kinds.contains(&ONLY_CERTIFICATE) && kinds.contains(&ONLY_GROUPS));
    }

    /// The copy that goes out on every link at once skips one it does not fit,
    /// which is sent its own. Otherwise that link would refuse it, and count an
    /// error each time.
    #[test]
    fn a_flooded_ogm_is_not_planned_for_a_link_it_does_not_fit() {
        let (sent, _) = relayed(&origin_in(5), 1, false);
        let whole = sent.iter().find(|f| f.egress == Egress::Auto).unwrap();
        let mut buf = [0u8; wayfinder::interfaces::frame::MAX_LINK_FRAME_LEN];
        let len = whole.payload.len();
        buf[..len].copy_from_slice(&whole.payload);
        let plan = plan_dispatch(
            &mut router_with_interfaces(2),
            Duration::ZERO,
            whole.dst,
            whole.protocol,
            Egress::Auto,
            len,
            &mut buf,
            &[None, Some(FanOut::broadcast(BLE_CAP))],
        )
        .unwrap();
        assert_eq!(plan.targets.iter().collect::<Vec<_>>(), [0]);
    }

    /// An OGM that fits goes on unchanged.
    #[test]
    fn a_relayed_ogm_that_fits_keeps_its_certificate() {
        let (sent, _) = relayed(&origin_in(0), 1, false);
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().all(|ogm| carries(ogm) == WHOLE));
        assert_eq!(sent[0].payload, sent[1].payload);
    }
}
