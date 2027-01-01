#![no_std]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Hop-by-hop link encryption: design 27, as changed by design 70 §3.3.
//!
//! Sans-I/O, heap-free and transport-agnostic. A [`LinkSec`] holds this node's
//! sender keys, the neighbours' keys and their replay state, and runs the
//! one-hop key exchange. The caller owns the links, the clock, the randomness
//! ([`Entropy`]) and the certificates ([`Membership`]).
//!
//! Everything here works on a link frame's *body*, the bytes after
//! `dst | src | protocol`, whose protocol is [`PROTOCOL`].

use interfaces::frame::Mac;
use wayfinder_auth::MembershipCert;

/// The link-frame protocol of a sealed frame and of a key-exchange message.
pub const PROTOCOL: u16 = 0x88B6;

/// Bytes [`LinkSec::seal`] adds to a payload: TCI, PN, the inner protocol and
/// the ICV.
pub const OVERHEAD: usize = 27;

/// A node can secure only its first eight interfaces: the TCI's port is 3 bits.
pub const MAX_INTERFACES: usize = 8;

/// How long a key request is outstanding before a further unknown frame may
/// replace it.
pub const RETRY_MS: u64 = 5_000;

/// The source of sender keys and nonces.
///
/// A weak or repeating source repeats every key on every boot, which is total
/// nonce reuse: a board with no working hardware RNG must not use this crate,
/// and the seed must never derive from the identity seed (design 27 §4.1).
pub trait Entropy {
    /// Fill `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);
}

/// What the exchange needs about a certified neighbour.
#[derive(Clone, Copy)]
pub struct Neighbor {
    /// The neighbour's certificate fingerprint.
    pub fingerprint: [u8; 8],
    /// The pairwise key shared with it.
    pub key: [u8; 32],
}

/// The caller's certificates, as the key exchange reads them.
pub trait Membership {
    /// This node's own certificate.
    fn own_cert(&self) -> &MembershipCert;
    /// A **one-hop** neighbour whose certificate is verified and not revoked.
    fn neighbor(&self, mac: Mac) -> Option<Neighbor>;
    /// Whether `cert` verifies against the trust anchor and the revocation
    /// list.
    fn verify(&self, cert: &MembershipCert) -> bool;
    /// The pairwise key with `x_pubkey` (`Keypair::pairwise_key`).
    fn agree(&self, x_pubkey: &[u8; 32]) -> Option<[u8; 32]>;
    /// Cache a certificate that [`verify`](Self::verify) accepted.
    fn admit(&mut self, cert: &MembershipCert, key: [u8; 32]);
}

/// One secured interface's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkConfig {
    /// How often the request and answer budgets each regain one.
    pub refill_ms: u64,
    /// The largest link frame the carrier takes, header included.
    pub max_frame: usize,
}

/// Which plain frames a node still accepts (design 70 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// None.
    Strict,
    /// Those from a neighbour that has never sent a sealed frame.
    Check,
}

/// Why a frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A plain frame that [`Mode`] does not admit.
    Untagged,
    /// Too short, an unknown version or kind, a reserved bit set, or an
    /// interface that is not secured.
    BadTag,
    /// A data frame that claims not to be encrypted.
    Downgrade,
    /// No key for this sender, port and key id.
    NoSa,
    /// A replayed counter, or one below the window.
    Late,
    /// It did not authenticate.
    NotValid,
    /// Our own frame, back again.
    SelfEcho,
    /// A frame under our own key that we never sent: a forked process.
    Clone,
    /// A key message from a node that is not a certified member, or whose
    /// certificate does not name the sender.
    Untrusted,
    /// A key message that answers nothing outstanding, or a repeat.
    Unsolicited,
    /// The budget for this interface is spent.
    RateLimited,
    /// No room for another neighbour or key. A live one is never evicted.
    TableFull,
    /// The scratch buffer cannot hold the plaintext.
    TooLong,
}

/// Why [`LinkSec::seal`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The interface is not secured.
    NoKey,
    /// `out` cannot hold the payload and [`OVERHEAD`].
    TooLong,
}

/// A frame that opened.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened<'a> {
    /// The protocol of the sealed frame.
    pub inner_proto: u16,
    /// Its payload, in the caller's scratch buffer.
    pub payload: &'a [u8],
}

/// One node's link security: `PEERS` neighbours per interface-and-MAC, `SAS`
/// neighbour keys.
pub struct LinkSec<E, const PEERS: usize, const SAS: usize> {
    mac: Mac,
    entropy: E,
}

impl<E: Entropy, const PEERS: usize, const SAS: usize> LinkSec<E, PEERS, SAS> {
    /// A node whose own MAC is `mac`, with no interface secured yet.
    pub fn new(mac: Mac, entropy: E) -> Self {
        Self { mac, entropy }
    }

    /// Secure interface `iface` and mint its sender key. `false` if `iface` is
    /// not below [`MAX_INTERFACES`].
    pub fn enable(&mut self, _iface: u8, _config: LinkConfig) -> bool {
        todo!()
    }

    /// The key id this node seals with on `iface`.
    pub fn key_id(&self, _iface: u8) -> Option<u32> {
        todo!()
    }

    /// Seal `payload` for `dst` into `out` and return the body's length.
    pub fn seal(
        &mut self,
        _iface: u8,
        _dst: Mac,
        _inner_proto: u16,
        _payload: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, SealError> {
        todo!()
    }

    /// Handle one received body of protocol [`PROTOCOL`].
    ///
    /// `Ok(Some)` is a data frame that opened into `scratch`; `Ok(None)` a key
    /// message that was consumed. `send(dst, body)` is called for each key
    /// message to transmit on `iface`, also when the frame is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn receive<'a>(
        &mut self,
        _members: &mut impl Membership,
        _iface: u8,
        _dst: Mac,
        _src: Mac,
        _body: &[u8],
        _now_ms: u64,
        _scratch: &'a mut [u8],
        _send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Result<Option<Opened<'a>>, Refusal> {
        todo!()
    }

    /// Whether a plain user-data frame from `src` may still be accepted.
    pub fn accept_plain(&self, _mode: Mode, _src: Mac) -> Result<(), Refusal> {
        todo!()
    }

    /// Forget a neighbour whose adverts timed out.
    pub fn forget(&mut self, _mac: Mac) {
        todo!()
    }

    /// Act on a revocation **not seen before**: drop the keys that certificate
    /// installed, mint new sender keys and refill the budgets.
    pub fn on_revocation(&mut self, _fingerprint: [u8; 8], _now_ms: u64) {
        todo!()
    }

    /// Neighbour keys held.
    pub fn keys_held(&self) -> usize {
        todo!()
    }
}
