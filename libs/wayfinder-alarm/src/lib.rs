//! The node's alarm board: the bounded set of conditions this node currently
//! believes are wrong.
//!
//! A node is already *observable* — `GetMetrics` for here-and-now gauges,
//! `GetLogs` for the record ring — but until now it could not **flag**
//! anything. When something anomalous happens (a flood of frames from an
//! unauthorized source, a run of failed management-API authentications, an OGM
//! replay), the evidence exists only as `trace!` lines in a ring that rolls over
//! in seconds under exactly the load that matters. Reading it requires already
//! watching, already at the right verbosity, and already knowing what to grep
//! for.
//!
//! An alarm survives that burst. It is a latched `(kind, subject)` condition
//! with a first/last timestamp and a coalesced count, held in a fixed-capacity
//! table, readable long after the traffic that caused it stopped.
//!
//! # Two layers
//!
//! [`AlarmBoard`] is plain owned state: no globals, no locks, and an explicit
//! `now_ms` on every method, exactly as `RateEstimator` in the routing core
//! takes its `now`. All of the coalescing, eviction and staleness logic lives
//! there, so it is deterministic and tests on a virtual clock.
//!
//! [`SharedBoard`] wraps one in the cross-target lock, stamps it from the
//! uptime clock, and mirrors new alarms into the log. A process-global instance
//! plus a scoped override ([`with_board`]) is what lets a raise site deep in the
//! routing core reach a board without carrying a handle — the same arrangement
//! `tracing` uses for its `Dispatch`, and for the same reason.
//!
//! ```
//! use wayfinder_alarm::AlarmKind;
//! use wayfinder_alarm::NodeId;
//! use wayfinder_alarm::Severity;
//! use wayfinder_alarm::Subject;
//! use wayfinder_alarm::alarm;
//!
//! let peer = Subject::Node(NodeId::new(&[0x02, 0, 0, 0, 0, 0x07]));
//! alarm!(
//!     Severity::Warning,
//!     AlarmKind::TrafficFlood,
//!     peer,
//!     "fps={}",
//!     4200
//! );
//! ```
//!
//! # Why the scope exists
//!
//! On a real node — a board, or a host running one `wayfinder-tap` — there is
//! one node per process, so the process-global board *is* the node's board and
//! nothing ever sets a scope. The simulator is the exception: it runs many nodes
//! in one process, each a `PyDriver`, and a single merged board would lose
//! precisely the per-node attribution its adversarial scenarios exist to show.
//! Wrapping a node's tick in [`with_board`] restores it.
//!
//! # Storm safety
//!
//! An alarm system that floods under attack is worse than none, so every part of
//! this is bounded by construction: raising an already-present condition
//! coalesces into its row rather than adding one, the table is fixed-capacity
//! with severity-aware eviction, and only a *new* or *escalated* alarm mirrors
//! into the log. Ten thousand frames of a flood produce one row and one log
//! line.
//!
//! # What lives elsewhere
//!
//! Nothing here decides *when* a condition holds. [`AlarmKind`] names the
//! conditions and this crate raises them; the detectors that call it are the
//! callers' business, and belong next to the state they watch.

#![cfg_attr(target_os = "none", no_std)]
// `unwrap`/`expect` are denied workspace-wide in production code; tests opt back
// out, matching every other crate here.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

extern crate alloc;

mod board;
mod global;
mod macros;

pub use board::ALARM_CAPACITY;
pub use board::Alarm;
pub use board::AlarmBoard;
pub use board::AlarmSnapshot;
pub use board::DETAIL_CAP;
pub use global::SharedBoard;
pub use global::clear;
pub use global::process_board;
pub use global::raise;
pub use global::raise_at;
pub use global::snapshot;
#[cfg(not(target_os = "none"))]
pub use global::with_board;

/// How bad a condition is, and — through [`hold_ms`](Severity::hold_ms) — how
/// long the node keeps asserting it before deciding it has stopped.
///
/// Ordered worst-last so `>` means "worse", which is what the severity ratchet
/// on a coalescing raise and the eviction policy on a full board both compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Worth recording, not worth waking anyone: a condition that is unusual
    /// but has a benign explanation more often than not.
    Info,
    /// Something is wrong and an operator should look: the mesh is still
    /// carrying traffic, but not the way it was configured to.
    Warning,
    /// Something is wrong *now* and is degrading or attacking the mesh.
    Critical,
}

impl Severity {
    /// How long after its last raise this severity is still reported as
    /// [`active`](Alarm::is_active).
    ///
    /// A de-assert delay, not a guess at duration: the node keeps claiming a
    /// condition until it has been quiet for this long. Worse conditions are
    /// held longer, so a client polling on a slow cadence cannot miss the
    /// serious ones between polls — the cost of being wrong in the "still
    /// firing" direction is far lower here than in the other.
    #[must_use]
    pub const fn hold_ms(self) -> u64 {
        match self {
            Self::Info => 60_000,
            Self::Warning => 300_000,
            Self::Critical => 900_000,
        }
    }

    /// A stable lowercase name, for the log line and for an operator-facing
    /// projection.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// What kind of condition an alarm reports.
///
/// A closed enum rather than a free-form string: the set of things a node can
/// flag is a design decision, not caller data, and a fixed set is what lets a
/// client render, group and threshold alarms it has never seen. Each variant
/// carries a stable [`code`](AlarmKind::code) so a future management-API
/// projection can add variants without renumbering.
///
/// Nothing in this crate decides *when* one of these holds — see the crate
/// docs. The variants name the conditions the mesh's own threat model already
/// identifies, so a detector has somewhere to report to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmKind {
    /// Frames are arriving from a source that fails authentication, in volume.
    /// One malformed frame is a `trace!`; a sustained stream of them is this.
    UnauthenticatedTraffic,
    /// A source or interface is offering frames far faster than this mesh's
    /// configured cadence explains.
    TrafficFlood,
    /// Repeated management-API authentication failures — the mesh's
    /// administrative front door being tried.
    ManagementAuthFailures,
    /// An OGM was accepted or seen whose sequence number this node has already
    /// processed: the signature of a replay rather than a fresh advertisement.
    OgmReplay,
    /// Traffic from a peer holding a certificate this node knows to be revoked.
    RevokedPeer,
    /// A link is failing I/O — the radio or its transport is not merely busy.
    /// `Info` for a failure that may be passing, `Warning` once a link fails a
    /// large share of what it is given to send.
    LinkErrors,
    /// A bounded table is at capacity and evicting, so the node is now
    /// forgetting state it would otherwise have kept.
    TableSaturation,
    /// This node cannot vouch for the time, in one of two ways.
    ///
    /// On a **host**: the system clock is not disciplined, so the node refuses
    /// every credential decision that depends on knowing the time.
    ///
    /// On a **credentialed node with no anchor**: the node judges no
    /// certificate validity window at all, so passive revocation-by-expiry is
    /// not being enforced here (design 20 §4.2, §7). That is a *supported*
    /// running state rather than a failure — the node routes, verifies every
    /// signature, and its clocked peers enforce expiry on its behalf — which is
    /// precisely why it needs an alarm: nothing else makes it visible.
    ///
    /// Latched rather than momentary in both cases: it stays wrong until
    /// someone fixes NTP or anchors the node, and an operator who sees only the
    /// downstream effects — a certificate that will not issue, a lapsed peer
    /// still being routed to — debugs the wrong thing. The node keeps routing,
    /// which is exactly why this needs saying out loud: it looks healthy.
    ClockUnsynchronized,
    /// This node's own mesh membership has been revoked: it holds a
    /// root-signed record naming itself, has dropped its certificate and trust
    /// anchor, and is inert until an authority re-admits it.
    ///
    /// Distinct from [`RevokedPeer`](Self::RevokedPeer), which is about
    /// somebody else. This one is the node reporting its own removal, and it
    /// is the only record of *why* the node went silent — so it is the alarm
    /// that has to survive the burst of frames that carried it.
    SelfRevoked,
    /// Two distinct identity keys are claiming one mesh address: a second
    /// CA-signed certificate arrived for a MAC whose held certificate is still
    /// live, under a different `ed_pubkey`, and was refused.
    ///
    /// Refused rather than honoured, so nothing is broken by the time this is
    /// raised — which is exactly why it has to be said out loud. A node that
    /// silently dropped the loser would present the same way as one with an
    /// intermittent radio, and the actual explanation (an authority that
    /// issued twice for one address, or an anchor no longer under the
    /// operator's sole control) is not something route flapping ever suggests.
    ///
    /// Addresses derived from an identity key carry 46 bits, so an accidental
    /// collision is negligible and a deliberate one is days of GPU time; this
    /// is a credential-issuance condition far more often than an address-space
    /// one.
    IdentityConflict,
    /// This node's own membership certificate is inside the last quarter of its
    /// validity window and has not been renewed yet.
    ///
    /// A *warning* condition, not a critical one: the node is fully working and
    /// routing normally while this is raised. That is precisely why it needs
    /// saying out loud — the failure it precedes is silent and total. When
    /// `not_after` passes, peers stop accepting this node's OGMs and the
    /// authority stops recognising it as a renewing holder, so recovery is no
    /// longer something the node can do alone: it re-enters the enrollment queue
    /// and waits for an operator.
    ///
    /// Distinct from [`SelfRevoked`](Self::SelfRevoked), which is the same
    /// outcome arrived at deliberately and already complete. This one is a
    /// deadline with time still on it, and it is latched so that a node nobody
    /// watched for a week still says why it is about to go quiet.
    CertExpiring,
    /// This node holds a membership certificate naming a MAC other than the
    /// address it routes under, so its own OGMs carry an originator its
    /// credential does not name.
    ///
    /// The ordinary way to reach this is a wholesale identity install: since
    /// design 09 §5 a certificate's MAC *is* the address its key derives, and
    /// a node adopts a newly installed seed's address on its next boot rather
    /// than mid-flight — `self_ident` is fixed at construction because
    /// changing it while running is a topology event every peer would have to
    /// be told about. So this is a transient, expected state that **clears
    /// itself on the next restart**, and saying so is the whole point: without
    /// it the condition is visible only to somebody who thinks to compare
    /// `GetNodeInfo`'s `node_id` against `GetSecurityStatus`'s `node_mac`,
    /// which is how it went unnoticed until a hardware rig found it
    /// (#60).
    ///
    /// Distinct from [`IdentityConflict`](Self::IdentityConflict), which is
    /// two keys claiming one address and is about *somebody else*: that one is
    /// a dispute needing the authority that issued twice, this one is settled
    /// by a reboot. A node still holding this after a restart is the genuinely
    /// bad case — a credential it cannot use — and means its address is not
    /// derived from its seed.
    CertifiedAddressMismatch,
    /// A renewed membership certificate was installed in memory but could not
    /// be written to durable storage.
    ///
    /// **Its own kind rather than a second use of
    /// [`CertExpiring`](Self::CertExpiring)**, and the distinction is
    /// load-bearing rather than tidy. The renewal-window row is *cleared* by
    /// the poll that finds the node no longer due — which is exactly the state
    /// a successful renewal produces. Raising this condition under that kind
    /// would have the renewal retire the very row reporting that the renewal
    /// was not made durable, leaving a board that is fine now and stale at its
    /// next reset with nothing on the board to say so.
    ///
    /// The node keeps routing under the renewed certificate meanwhile, which is
    /// why this is a warning and not a critical: nothing is broken until
    /// somebody power-cycles it, and that is precisely the window in which an
    /// operator can still act.
    CertNotDurable,
    /// This node's revocation list could not be written to durable storage.
    ///
    /// The router keeps enforcing every record it holds, so nothing is wrong
    /// yet: a restart would forget the unsaved ones, and a revoked member would
    /// be trusted again until the record is heard again (design 03 §3.1.3).
    /// Cleared once the list is saved.
    RevocationNotDurable,
    /// A certificate the mesh root genuinely signed was refused because no
    /// node can safely accept it: today, because its X25519 key is a
    /// low-order point, which would make every pairwise key derived from it
    /// public and every directed-frame tag forgeable by anyone.
    ///
    /// Raised against the address the certificate names, from each door a
    /// certificate enters by (an OGM, a lazy-distribution reply, a
    /// lazy-distribution request). Only a valid root signature reaches the
    /// check, so an outsider cannot raise it: it says the authority minted a
    /// broken credential, through a key-generation bug or because the root is
    /// no longer under the operator's sole control.
    ///
    /// Distinct from [`IdentityConflict`](Self::IdentityConflict), which is
    /// also a misissuance but a dispute between two keys over one address. This
    /// one is a single certificate that is unusable on its own, and the remedy
    /// is to revoke it and enrol the holder again.
    ///
    /// `Warning`: the refusal already protects the mesh; the holder simply
    /// cannot join until it is re-enrolled.
    MisissuedCertificate,
    /// Data this node sent through a neighbour did not arrive, or the reports
    /// about it did not come back (design 46).
    ///
    /// Raised against that first hop, which is not to say it dropped anything:
    /// the loss may be past it, or on the way back. On an authenticated mesh
    /// the node uses any other next hop in good order instead, for that
    /// destination (design 71). `Warning`, repeated while it goes on, and cleared once the
    /// data through that neighbour arrives again.
    DataNotDelivered,
    /// This node has no boot epoch, so it does not track the delivery of its
    /// own traffic: the record of the last one could not be read, or the next
    /// could not be stored (design 46 §3.1).
    ///
    /// Raised at startup against this node, and it holds until a restart that
    /// finds the record fixed or gone. The node routes as usual. It says so
    /// because the silence would otherwise look like all data arriving.
    DeliveryEpochLost,
    /// This node is being asked to send more than it can, so it is dropping
    /// frames: a link's medium was too busy to take them, or a board's outgoing
    /// buffer was full.
    ///
    /// Raised against the link for the first and against the node for the
    /// second, since one buffer serves every link. Only frames this node threw
    /// away itself count: what a radio module or an operating system drops
    /// after accepting it is invisible here.
    ///
    /// Distinct from [`LinkErrors`](Self::LinkErrors), which is a link that is
    /// broken. This one works, and there is too much for it.
    Overloaded,
    /// This node forgot a revocation that was still in force, because its list of
    /// them was full. The node it revoked can rejoin through here until its
    /// certificate expires.
    ///
    /// Distinct from [`TableSaturation`](Self::TableSaturation), which anyone in
    /// range can cause and which costs the node routes or traffic, not
    /// enforcement.
    RevocationForgotten,
    /// A neighbour proved that it holds its key, but fewer than a quarter of
    /// the data frames this node sent it arrived. Either the link is very
    /// lossy, or a radio between the two is repeating the neighbour's control
    /// traffic and swallowing the data.
    ///
    /// Distinct from [`DataNotDelivered`](Self::DataNotDelivered), which is
    /// measured end to end and may be about a node further on. This is about
    /// the first hop alone, and the node stops routing through it while it
    /// hears another way.
    NextHopNotDelivering,
}

impl AlarmKind {
    /// A stable numeric code, so a wire projection is not tied to declaration
    /// order and a variant can be added without renumbering the rest.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::UnauthenticatedTraffic => 1,
            Self::TrafficFlood => 2,
            Self::ManagementAuthFailures => 3,
            Self::OgmReplay => 4,
            Self::RevokedPeer => 5,
            Self::LinkErrors => 6,
            Self::TableSaturation => 7,
            Self::ClockUnsynchronized => 8,
            Self::SelfRevoked => 9,
            Self::IdentityConflict => 10,
            Self::CertExpiring => 11,
            Self::CertifiedAddressMismatch => 12,
            Self::CertNotDurable => 13,
            Self::RevocationNotDurable => 14,
            Self::MisissuedCertificate => 15,
            Self::DataNotDelivered => 16,
            Self::DeliveryEpochLost => 17,
            Self::Overloaded => 18,
            Self::RevocationForgotten => 19,
            Self::NextHopNotDelivering => 20,
        }
    }

    /// A stable snake-case name, for the log line and for an operator-facing
    /// projection.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnauthenticatedTraffic => "unauthenticated_traffic",
            Self::TrafficFlood => "traffic_flood",
            Self::ManagementAuthFailures => "management_auth_failures",
            Self::OgmReplay => "ogm_replay",
            Self::RevokedPeer => "revoked_peer",
            Self::LinkErrors => "link_errors",
            Self::TableSaturation => "table_saturation",
            Self::ClockUnsynchronized => "clock_unsynchronized",
            Self::SelfRevoked => "self_revoked",
            Self::IdentityConflict => "identity_conflict",
            Self::CertExpiring => "cert_expiring",
            Self::CertifiedAddressMismatch => "certified_address_mismatch",
            Self::CertNotDurable => "cert_not_durable",
            Self::RevocationNotDurable => "revocation_not_durable",
            Self::MisissuedCertificate => "misissued_certificate",
            Self::DataNotDelivered => "data_not_delivered",
            Self::DeliveryEpochLost => "delivery_epoch_lost",
            Self::Overloaded => "overloaded",
            Self::RevocationForgotten => "revocation_forgotten",
            Self::NextHopNotDelivering => "next_hop_not_delivering",
        }
    }
}

/// Raw identifier bytes naming who an alarm is about.
///
/// Deliberately address-family agnostic and deliberately *not* a
/// `wayfinder-auth` or `interfaces` type: it holds a 6-byte `Mac`, a 1-byte
/// short address, or the leading bytes of a key fingerprint equally well, and a
/// dependency on either of those crates would be a cycle the moment one of them
/// wants to raise an alarm. The management API already takes the same line with
/// its `bytes node_id` fields.
///
/// [`MAX_LEN`](NodeId::MAX_LEN) bytes is enough to identify a mesh node exactly
/// and enough of a fingerprint to identify a key in practice; a longer
/// identifier is truncated to its leading bytes rather than rejected, because a
/// slightly less precise subject beats no alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeId {
    /// The identifier, left-aligned; bytes at and beyond `len` are zero.
    bytes: [u8; Self::MAX_LEN],
    /// How many of `bytes` are significant.
    len: u8,
}

impl NodeId {
    /// Longest identifier retained, in bytes.
    pub const MAX_LEN: usize = 8;

    /// Take up to [`MAX_LEN`](Self::MAX_LEN) leading bytes of `id`.
    #[must_use]
    pub fn new(id: &[u8]) -> Self {
        let len = id.len().min(Self::MAX_LEN);
        let mut bytes = [0u8; Self::MAX_LEN];
        bytes[..len].copy_from_slice(&id[..len]);
        Self {
            bytes,
            // `len` is bounded by `MAX_LEN`, which is far below `u8::MAX`.
            len: len as u8,
        }
    }

    /// The significant bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl core::fmt::Display for NodeId {
    /// Colon-delimited hex, the form every other node identifier in this
    /// project is displayed in.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, byte) in self.as_bytes().iter().enumerate() {
            if i > 0 {
                write!(f, ":")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Who or what an alarm is about — the other half of its identity, alongside
/// its [`AlarmKind`].
///
/// Two alarms of one kind about different subjects are separate conditions, so
/// one misbehaving peer can never mask another by coalescing into its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    /// A peer, by mesh identifier or key fingerprint.
    Node(NodeId),
    /// One of this node's links, by interface index.
    Interface(u8),
    /// Nothing more specific than "this node" — a property of the node itself,
    /// such as a saturated table.
    None,
}

impl core::fmt::Display for Subject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Node(id) => write!(f, "{id}"),
            Self::Interface(idx) => write!(f, "iface{idx}"),
            Self::None => write!(f, "-"),
        }
    }
}

/// What a [`raise`] did.
///
/// Returned so a caller can gate a side effect on the outcome — which is how
/// the log mirroring stays storm-safe — and so a test can assert on the
/// board's decision rather than inferring it from the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Raised {
    /// The condition was not on the board and now is.
    New,
    /// The condition was already on the board; its count and recency advanced.
    Coalesced,
    /// As [`Coalesced`](Self::Coalesced), and the row's severity rose to meet
    /// this raise.
    Escalated,
    /// The board was full of conditions at least this severe, so this one was
    /// counted (see [`AlarmBoard::dropped`]) but not recorded.
    Dropped,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind this build knows about.  Spelled out rather than derived so
    /// that adding a variant is a deliberate edit here too — which is what makes
    /// the uniqueness check below a real guard rather than a tautology.
    const ALL: &[AlarmKind] = &[
        AlarmKind::UnauthenticatedTraffic,
        AlarmKind::TrafficFlood,
        AlarmKind::ManagementAuthFailures,
        AlarmKind::OgmReplay,
        AlarmKind::RevokedPeer,
        AlarmKind::LinkErrors,
        AlarmKind::TableSaturation,
        AlarmKind::ClockUnsynchronized,
        AlarmKind::SelfRevoked,
        AlarmKind::IdentityConflict,
        AlarmKind::CertExpiring,
        AlarmKind::CertifiedAddressMismatch,
        AlarmKind::CertNotDurable,
        AlarmKind::RevocationNotDurable,
        AlarmKind::MisissuedCertificate,
        AlarmKind::DataNotDelivered,
        AlarmKind::DeliveryEpochLost,
        AlarmKind::Overloaded,
        AlarmKind::RevocationForgotten,
        AlarmKind::NextHopNotDelivering,
    ];

    /// Codes and names are a wire contract: a client renders a row by them, so
    /// two kinds sharing either would make one condition indistinguishable from
    /// another on every dashboard at once.
    #[test]
    fn every_kind_has_a_unique_code_and_name() {
        for (i, a) in ALL.iter().enumerate() {
            for b in &ALL[i + 1..] {
                assert_ne!(a.code(), b.code(), "{a:?} and {b:?} share a code");
                assert_ne!(a.as_str(), b.as_str(), "{a:?} and {b:?} share a name");
            }
            assert_ne!(a.code(), 0, "0 is reserved for the unspecified wire value");
        }
    }

    /// The condition this node reports about its *own* certificate, distinct
    /// from [`AlarmKind::SelfRevoked`]: an expiring cert is still working and
    /// still renewable, where a revoked one has already gone inert.  Pinned
    /// because the remedies differ — wait for (or trigger) a renewal, versus
    /// re-enroll from scratch.
    #[test]
    fn cert_expiring_is_its_own_condition() {
        assert_eq!(AlarmKind::CertExpiring.code(), 11);
        assert_eq!(AlarmKind::CertExpiring.as_str(), "cert_expiring");
        assert_ne!(AlarmKind::CertExpiring, AlarmKind::SelfRevoked);
    }

    /// The node routing under one address while certified for another, which
    /// is a *this node* condition and not the two-keys-one-address dispute
    /// [`AlarmKind::IdentityConflict`] reports about somebody else.
    ///
    /// Pinned separately because the remedies could not be less alike: this
    /// one clears itself on the next restart, where an identity conflict needs
    /// the authority that issued twice.
    #[test]
    fn a_certified_address_mismatch_is_not_an_identity_conflict() {
        assert_eq!(AlarmKind::CertifiedAddressMismatch.code(), 12);
        assert_eq!(
            AlarmKind::CertifiedAddressMismatch.as_str(),
            "certified_address_mismatch"
        );
        assert_ne!(
            AlarmKind::CertifiedAddressMismatch,
            AlarmKind::IdentityConflict
        );
    }

    /// A root-signed certificate this node refused as unusable, pinned apart
    /// from [`AlarmKind::IdentityConflict`]: both are misissuances, but an
    /// identity conflict is two keys disputing one address, while this is one
    /// certificate that no node can ever accept.
    #[test]
    fn a_misissued_certificate_is_its_own_condition() {
        assert_eq!(AlarmKind::MisissuedCertificate.code(), 15);
        assert_eq!(
            AlarmKind::MisissuedCertificate.as_str(),
            "misissued_certificate"
        );
        assert_ne!(AlarmKind::MisissuedCertificate, AlarmKind::IdentityConflict);
    }
}
