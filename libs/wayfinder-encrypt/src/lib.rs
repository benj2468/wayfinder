//! End-to-end encryption of unicast on the mesh's one interface (design 70
//! §3.2 and §3.6).
//!
//! [`Encryptor`] stands between the host's TAP and the mesh. It seals each
//! unicast frame for the member that owns its destination MAC, opens what
//! members seal for this node, runs the key swap, and keeps track of which
//! member each IP address belongs to.
//!
//! It does no I/O and reads no clock: every call takes `now`, a monotonic time
//! since any fixed instant, and returns the frames to write.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod addr;

use std::time::Duration;

use interfaces::frame::Mac;
pub use wayfinder_auth::Mode;
use wayfinder_auth::TrustAnchor;
use wayfinder_auth::VerifiedCert;

pub use addr::PREFIX_LEN;
pub use addr::computed_address;

/// EtherType of a sealed frame and of the key swap: IEEE's second local
/// experimental number. A constant, so that two nodes cannot disagree.
pub const SEALED_ETHERTYPE: u16 = 0x88B6;

/// What sealing adds to a frame: WireGuard's 32 bytes and the EtherType that
/// moved inside. The interface's MTU drops by this.
pub const OVERHEAD: u16 = 34;

/// The most members sealed for at once (design 70 §6).
pub const MAX_MEMBERS: usize = 128;

/// This node's identity in the mesh it is in.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnIdentity {
    /// The Ed25519 identity seed the node's WireGuard key is derived from.
    pub seed: [u8; 32],
    /// The mesh. A node that moves to another starts over.
    pub mesh: TrustAnchor,
}

/// Prints everything but the seed.
impl std::fmt::Debug for OwnIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnIdentity")
            .field("mesh_id", &self.mesh.mesh_id)
            .finish_non_exhaustive()
    }
}

/// What the router knows, as of one moment.
#[derive(Clone, Debug, Default)]
pub struct MeshView {
    /// This node's identity, or `None` while it belongs to no mesh.
    pub own: Option<OwnIdentity>,
    /// The members whose own signed advert has verified and has not timed out,
    /// revoked ones left out.
    pub members: Vec<VerifiedCert>,
}

/// Frames to write, each a whole Ethernet frame.
#[derive(Debug, Default)]
pub struct Out {
    /// For the router, as if the host had sent them.
    pub mesh: Vec<Vec<u8>>,
    /// For the host's TAP.
    pub host: Vec<Vec<u8>>,
}

/// Counts of what went unencrypted and what was refused. Frames dropped while
/// a key was being fetched are counted in [`Encryptor::swap_frames_dropped`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Unicast frames sent plain, under [`Mode::Check`].
    pub plain_out: u64,
    /// Plain unicast frames accepted, under [`Mode::Check`].
    pub plain_in: u64,
    /// Frames from the host that could not be sealed and were dropped.
    pub unsent: u64,
    /// Plain unicast frames from the mesh refused, under [`Mode::Strict`].
    pub plain_refused: u64,
    /// Sealed frames for another MAC than this node's.
    pub wrong_dst: u64,
    /// Sealed frames that did not open under the session of their source.
    pub unopened: u64,
    /// Frames refused because an address in them belongs to another member.
    pub address_refused: u64,
}

/// The encryption state of one node.
pub struct Encryptor {
    own_mac: Mac,
    mode: Mode,
    answer_refill: Duration,
    stats: Stats,
}

impl Encryptor {
    /// For the node at `own_mac`, which is also its TAP's MAC. `answer_refill`
    /// is how often one spent key answer comes back: a minute on a radio link,
    /// a second on UDP and Ethernet.
    pub fn new(own_mac: Mac, mode: Mode, answer_refill: Duration) -> Self {
        Self {
            own_mac,
            mode,
            answer_refill,
            stats: Stats::default(),
        }
    }

    /// Follow the mesh: call at least once a second.
    pub fn sync(&mut self, view: &MeshView) {
        let _ = view;
        todo!()
    }

    /// A frame the host sent.
    pub fn from_host(&mut self, now: Duration, frame: &[u8]) -> Out {
        let _ = (now, frame, self.own_mac, self.mode, self.answer_refill);
        todo!()
    }

    /// A frame the router delivered to this node.
    pub fn from_mesh(&mut self, now: Duration, frame: &[u8]) -> Out {
        let _ = (now, frame);
        todo!()
    }

    /// Run the timers: call a few times a second.
    pub fn tick(&mut self, now: Duration) -> Out {
        let _ = now;
        todo!()
    }

    /// What was sent plain or refused so far.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// User frames the key swap dropped.
    pub fn swap_frames_dropped(&self) -> u64 {
        todo!()
    }
}

#[cfg(test)]
mod tests;
