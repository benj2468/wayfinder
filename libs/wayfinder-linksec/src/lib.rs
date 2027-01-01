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

mod replay;
mod wire;

use blake2::Blake2sMac;
use blake2::digest::Mac as _;
use blake2::digest::consts::U32;
use heapless::Vec;
use interfaces::frame::Mac;
use wayfinder_auth::MembershipCert;
use wayfinder_auth::aead;

use crate::replay::Window;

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

/// [`Entropy`] expanded from one random seed, for a caller that holds no
/// generator of its own: keyed BLAKE2s over a counter.
///
/// The seed must be fresh randomness at every boot, and never derived from the
/// identity seed (design 27 §4.1).
pub struct SeededEntropy {
    seed: [u8; 32],
    counter: u64,
}

impl SeededEntropy {
    /// Expand `seed`.
    pub fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl Entropy for SeededEntropy {
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            #[expect(
                clippy::expect_used,
                reason = "BLAKE2s accepts every key of 1 to 32 bytes; this one is 32"
            )]
            let mut h = <Blake2sMac<U32>>::new_from_slice(&self.seed)
                .expect("a 32-byte key is a valid BLAKE2s key");
            h.update(b"wayfinder-linksec-entropy-v1");
            h.update(&self.counter.to_be_bytes());
            let block: [u8; 32] = h.finalize().into_bytes().into();
            for (o, b) in chunk.iter_mut().zip(block) {
                *o = b;
            }
            self.counter += 1;
        }
    }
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
    /// A **one-hop** neighbour whose certificate is verified and not revoked,
    /// and whose adverts are heard directly on interface `iface`. A neighbour
    /// on another interface is a stranger here: each interface's budget grows
    /// only with its own neighbours (design 70 §3.3).
    fn neighbor(&self, iface: u8, mac: Mac) -> Option<Neighbor>;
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

/// This node's key for one interface.
#[derive(Clone, Copy)]
struct SenderKey {
    key: [u8; 32],
    id: u32,
    /// The counter the next frame takes.
    next: u32,
}

/// One secured interface: its sender key and its budgets (design 70 §3.3).
#[derive(Clone, Copy)]
struct Interface {
    config: LinkConfig,
    sender: SenderKey,
    requests: u32,
    answers: u32,
    need_certs: u32,
    /// Answers to certificates of MACs that are not neighbours: at most one.
    /// shortcut: a rebooted node answers one neighbour per period until it has
    /// their certificates; raise it if the simulator shows slow rejoins.
    strangers: u32,
    refilled_ms: u64,
}

/// A key request awaiting its answer.
#[derive(Clone, Copy)]
struct Pending {
    nonce: [u8; 16],
    sent_ms: u64,
    /// The neighbour's port, and the key id its frame carried (0 for none).
    port: u8,
    wanted: u32,
    /// A `NeedCert` has already been answered.
    retried: bool,
    /// An answer's certificate has had its signature checked.
    checked: bool,
}

/// Exchange state for one neighbour heard on one interface. Created only for a
/// certified neighbour, so a forger cannot fill the table.
struct Peer {
    mac: Mac,
    iface: u8,
    pending: Option<Pending>,
    /// When a frame under a key we do not hold was last heard from it.
    wanted_ms: Option<u64>,
    /// The last request nonce answered with a key, answered only once.
    answered: Option<[u8; 16]>,
    /// An exchange completed since boot, so certificates stay off the air.
    exchanged: bool,
    /// A sealed frame from it has opened.
    sealed: bool,
}

/// A neighbour's sender key, as installed on one interface.
struct Sa {
    mac: Mac,
    iface: u8,
    port: u8,
    key: [u8; 32],
    id: u32,
    /// A key id this one superseded: not worth asking for again.
    stale: u32,
    window: Window,
    /// The certificate that installed it.
    fingerprint: [u8; 8],
}

/// How many keys one neighbour may hold here (design 27 §4.5).
const QUOTA: usize = 2;

/// `K_wrap` (design 27 §4.3): single-use, because every `KeyResp` draws a
/// fresh `resp_nonce`.
#[allow(clippy::too_many_arguments)]
fn wrap_key(
    pairwise: &[u8; 32],
    owner: Mac,
    receiver: Mac,
    owner_fpr: &[u8; 8],
    receiver_fpr: &[u8; 8],
    request_nonce: &[u8; 16],
    resp_nonce: &[u8; 16],
    port: u8,
    key_id: u32,
) -> [u8; 32] {
    #[expect(
        clippy::expect_used,
        reason = "BLAKE2s accepts every key of 1 to 32 bytes; this one is 32"
    )]
    let mut h =
        <Blake2sMac<U32>>::new_from_slice(pairwise).expect("a 32-byte key is a valid BLAKE2s key");
    h.update(b"wayfinder-linksec-wrap-v1");
    h.update(&owner.0);
    h.update(&receiver.0);
    h.update(owner_fpr);
    h.update(receiver_fpr);
    h.update(request_nonce);
    h.update(resp_nonce);
    h.update(&[port]);
    h.update(&key_id.to_be_bytes());
    h.finalize().into_bytes().into()
}

/// The AEAD nonce: four zero bytes, then the PN.
fn nonce(key_id: u32, counter: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..8].copy_from_slice(&key_id.to_be_bytes());
    n[8..].copy_from_slice(&counter.to_be_bytes());
    n
}

/// `dst | src | protocol | TCI | PN`.
fn aad(dst: Mac, src: Mac, tci: u8, key_id: u32, counter: u32) -> [u8; 23] {
    let mut a = [0u8; 23];
    a[..6].copy_from_slice(&dst.0);
    a[6..12].copy_from_slice(&src.0);
    a[12..14].copy_from_slice(&PROTOCOL.to_be_bytes());
    a[14] = tci;
    a[15..19].copy_from_slice(&key_id.to_be_bytes());
    a[19..].copy_from_slice(&counter.to_be_bytes());
    a
}

/// A fresh sender key. The id is never 0, which means "no key id" elsewhere.
fn mint(entropy: &mut impl Entropy) -> SenderKey {
    let mut key = [0u8; 32];
    entropy.fill(&mut key);
    let mut id = [0u8; 4];
    entropy.fill(&mut id);
    SenderKey {
        key,
        id: u32::from_be_bytes(id).max(1),
        next: 0,
    }
}

/// Open `ciphertext` into `scratch` and split off the inner protocol.
fn open<'a>(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    icv: &[u8; aead::ICV_LEN],
    scratch: &'a mut [u8],
) -> Result<Opened<'a>, Refusal> {
    let plain = scratch
        .get_mut(..ciphertext.len())
        .ok_or(Refusal::TooLong)?;
    plain.copy_from_slice(ciphertext);
    aead::open_in_place(key, nonce, aad, plain, icv).map_err(|_| Refusal::NotValid)?;
    let (proto, payload) = plain.split_first_chunk::<2>().ok_or(Refusal::BadTag)?;
    Ok(Opened {
        inner_proto: u16::from_be_bytes(*proto),
        payload,
    })
}

/// A proven sender: its certificate fingerprint and pairwise key.
type Identity = ([u8; 8], [u8; 32]);

/// One node's link security: exchange state for `PEERS` neighbours (counted per
/// interface) and `SAS` neighbour keys.
pub struct LinkSec<E, const PEERS: usize, const SAS: usize, const IFACES: usize = MAX_INTERFACES> {
    mac: Mac,
    entropy: E,
    interfaces: [Option<Interface>; IFACES],
    peers: Vec<Peer, PEERS>,
    sas: Vec<Sa, SAS>,
}

impl<E: Entropy, const PEERS: usize, const SAS: usize, const IFACES: usize>
    LinkSec<E, PEERS, SAS, IFACES>
{
    /// A node whose own MAC is `mac`, with no interface secured yet.
    pub fn new(mac: Mac, entropy: E) -> Self {
        Self {
            mac,
            entropy,
            interfaces: [None; IFACES],
            peers: Vec::new(),
            sas: Vec::new(),
        }
    }

    /// Secure interface `iface` and mint its sender key. `false` if `iface` is
    /// not below `IFACES` and [`MAX_INTERFACES`].
    pub fn enable(&mut self, iface: u8, config: LinkConfig) -> bool {
        let sender = mint(&mut self.entropy);
        let Some(slot) = self
            .interfaces
            .get_mut(usize::from(iface))
            .filter(|_| usize::from(iface) < MAX_INTERFACES)
        else {
            return false;
        };
        *slot = Some(Interface {
            config,
            sender,
            requests: 0,
            answers: 0,
            // A rebooted node knows nobody yet.
            need_certs: 1,
            strangers: 1,
            refilled_ms: 0,
        });
        true
    }

    /// The key id this node seals with on `iface`.
    pub fn key_id(&self, iface: u8) -> Option<u32> {
        self.interface(iface).map(|i| i.sender.id)
    }

    /// Seal `payload` for `dst` into `out` and return the body's length.
    pub fn seal(
        &mut self,
        iface: u8,
        dst: Mac,
        inner_proto: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SealError> {
        let src = self.mac;
        let i = self
            .interfaces
            .get_mut(usize::from(iface))
            .and_then(Option::as_mut)
            .ok_or(SealError::NoKey)?;
        let len = payload
            .len()
            .checked_add(OVERHEAD)
            .ok_or(SealError::TooLong)?;
        let out = out.get_mut(..len).ok_or(SealError::TooLong)?;
        // The counter never wraps under one key.
        if i.sender.next == u32::MAX {
            i.sender = mint(&mut self.entropy);
        }
        let (id, counter) = (i.sender.id, i.sender.next);
        let tci = wire::data_tci(iface);
        let (header, rest) = out.split_at_mut(wire::DATA_HEADER);
        header[0] = tci;
        header[1..5].copy_from_slice(&id.to_be_bytes());
        header[5..].copy_from_slice(&counter.to_be_bytes());
        let (buf, icv) = rest.split_at_mut(2 + payload.len());
        buf[..2].copy_from_slice(&inner_proto.to_be_bytes());
        buf[2..].copy_from_slice(payload);
        let tag = aead::seal_in_place(
            &i.sender.key,
            &nonce(id, counter),
            &aad(dst, src, tci, id, counter),
            buf,
        )
        .map_err(|_| SealError::TooLong)?;
        icv.copy_from_slice(&tag);
        i.sender.next += 1;
        Ok(len)
    }

    /// Handle one received body of protocol [`PROTOCOL`].
    ///
    /// `Ok(Some)` is a data frame that opened into `scratch`; `Ok(None)` a key
    /// message that was consumed. `send(dst, body)` is called for each key
    /// message to transmit on `iface`, also when the frame is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn receive<'a>(
        &mut self,
        members: &mut impl Membership,
        iface: u8,
        dst: Mac,
        src: Mac,
        body: &[u8],
        now_ms: u64,
        scratch: &'a mut [u8],
        send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Result<Option<Opened<'a>>, Refusal> {
        if self.interface(iface).is_none() {
            return Err(Refusal::BadTag);
        }
        self.refill(iface, now_ms);
        match wire::parse(body)? {
            wire::Body::Data(data) => self
                .data(members, iface, dst, src, data, now_ms, scratch, send)
                .map(Some),
            wire::Body::Control { port, message } => {
                if dst != self.mac || src == self.mac {
                    return Err(Refusal::Unsolicited);
                }
                match message {
                    wire::Message::KeyReq(m) => {
                        self.key_req(members, iface, src, port, m, now_ms, send)
                    }
                    wire::Message::KeyResp(m) => self.key_resp(members, iface, src, m, send),
                    wire::Message::NeedCert { req_nonce } => {
                        self.need_cert(members, iface, src, req_nonce, now_ms, send)
                    }
                }
                .map(|()| None)
            }
        }
    }

    /// Whether a plain user-data frame from `src` may still be accepted.
    pub fn accept_plain(&self, mode: Mode, src: Mac) -> Result<(), Refusal> {
        let sealed = self.peers.iter().any(|p| p.mac == src && p.sealed);
        match mode {
            Mode::Check if !sealed => Ok(()),
            _ => Err(Refusal::Untagged),
        }
    }

    /// Whether `mac` is known to encrypt: a frame of its has opened, or it has
    /// asked for our key and been answered.
    pub fn encrypts(&self, mac: Mac) -> bool {
        self.peers
            .iter()
            .any(|p| p.mac == mac && (p.sealed || p.answered.is_some()))
    }

    /// Forget a neighbour whose adverts timed out.
    pub fn forget(&mut self, mac: Mac) {
        self.sas.retain(|s| s.mac != mac);
        self.peers.retain(|p| p.mac != mac);
        self.clamp_budgets();
    }

    /// Act on a revocation **not seen before**: drop the keys that certificate
    /// installed, mint new sender keys and refill the budgets.
    ///
    /// Every interface re-keys, whether or not the revoked node was heard
    /// there: this node cannot tell for certain who holds its key.
    pub fn on_revocation(&mut self, fingerprint: [u8; 8], now_ms: u64) {
        while let Some(i) = self.sas.iter().position(|s| s.fingerprint == fingerprint) {
            let mac = self.sas[i].mac;
            self.forget(mac);
        }
        self.rekey(now_ms);
    }

    /// Mint a new sender key on every secured interface and refill its
    /// budgets: the second half of [`on_revocation`](Self::on_revocation), for
    /// a caller that knows revoked nodes by MAC and has
    /// [`retain`](Self::retain)ed only the others.
    pub fn rekey(&mut self, now_ms: u64) {
        for n in 0..IFACES {
            let cap = self.peer_count(n as u8);
            if let Some(i) = self.interfaces[n].as_mut() {
                i.sender = mint(&mut self.entropy);
                (i.requests, i.answers, i.need_certs) = (cap, cap, cap.max(1));
                i.strangers = 1;
                i.refilled_ms = now_ms;
            }
        }
    }

    /// [`forget`](Self::forget) every neighbour `keep` refuses.
    pub fn retain(&mut self, mut keep: impl FnMut(Mac) -> bool) {
        self.sas.retain(|s| keep(s.mac));
        self.peers.retain(|p| keep(p.mac));
        self.clamp_budgets();
    }

    /// Drop every neighbour and sender key, as on a change of credential. Each
    /// interface must be [`enable`](Self::enable)d again; the entropy source
    /// carries on, so no key repeats.
    pub fn reset(&mut self) {
        self.sas.clear();
        self.peers.clear();
        self.interfaces = [None; IFACES];
    }

    /// Neighbour keys held.
    pub fn keys_held(&self) -> usize {
        self.sas.len()
    }

    fn interface(&self, iface: u8) -> Option<&Interface> {
        self.interfaces.get(usize::from(iface))?.as_ref()
    }

    fn peer_count(&self, iface: u8) -> u32 {
        self.peers.iter().filter(|p| p.iface == iface).count() as u32
    }

    fn clamp_budgets(&mut self) {
        for n in 0..IFACES {
            let cap = self.peer_count(n as u8);
            if let Some(i) = self.interfaces[n].as_mut() {
                i.requests = i.requests.min(cap);
                i.answers = i.answers.min(cap);
                i.need_certs = i.need_certs.min(cap.max(1));
            }
        }
    }

    /// Give back one of each budget for every whole period that has passed.
    fn refill(&mut self, iface: u8, now_ms: u64) {
        let cap = self.peer_count(iface);
        let Some(i) = self
            .interfaces
            .get_mut(usize::from(iface))
            .and_then(Option::as_mut)
        else {
            return;
        };
        let period = i.config.refill_ms.max(1);
        let n = now_ms.saturating_sub(i.refilled_ms) / period;
        if n == 0 {
            return;
        }
        let add = u32::try_from(n).unwrap_or(u32::MAX);
        i.requests = i.requests.saturating_add(add).min(cap);
        i.answers = i.answers.saturating_add(add).min(cap);
        i.need_certs = i.need_certs.saturating_add(add).min(cap.max(1));
        i.strangers = 1;
        i.refilled_ms += n * period;
    }

    /// The exchange state for `mac` on `iface`, which the caller has checked is
    /// a certified neighbour. A new one adds one to each budget, so a rebooted
    /// node can ask for and answer everybody at once.
    fn peer(&mut self, iface: u8, mac: Mac, now_ms: u64) -> Option<usize> {
        if let Some(n) = self
            .peers
            .iter()
            .position(|p| p.iface == iface && p.mac == mac)
        {
            return Some(n);
        }
        self.peers
            .push(Peer {
                mac,
                iface,
                pending: None,
                wanted_ms: None,
                answered: None,
                exchanged: false,
                sealed: false,
            })
            .ok()?;
        let first = self.peer_count(iface) == 1;
        if let Some(i) = self.interfaces[usize::from(iface)].as_mut() {
            if first {
                i.refilled_ms = now_ms;
                i.need_certs = i.need_certs.max(1);
            } else {
                i.need_certs += 1;
            }
            i.requests += 1;
            i.answers += 1;
        }
        Some(self.peers.len() - 1)
    }

    /// Spend one request and record it as outstanding. `None` when one already
    /// is, or the budget is spent. Neighbours with no key here go first.
    fn new_request(&mut self, peer: usize, port: u8, wanted: u32, now_ms: u64) -> Option<[u8; 16]> {
        let p = &self.peers[peer];
        let (iface, mac) = (p.iface, p.mac);
        if p.pending
            .is_some_and(|r| now_ms.saturating_sub(r.sent_ms) < RETRY_MS)
        {
            return None;
        }
        let keyed = |mac: Mac| self.sas.iter().any(|s| s.iface == iface && s.mac == mac);
        let period = self.interface(iface)?.config.refill_ms;
        // A silent one stops holding a request back after one period.
        let talking = |p: &Peer| {
            p.wanted_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < period)
        };
        let reserved = if keyed(mac) {
            self.peers
                .iter()
                .filter(|p| p.iface == iface && !keyed(p.mac) && talking(p))
                .count() as u32
        } else {
            0
        };
        let i = self.interfaces[usize::from(iface)].as_mut()?;
        if i.requests <= reserved {
            return None;
        }
        i.requests -= 1;
        let mut nonce = [0u8; 16];
        self.entropy.fill(&mut nonce);
        self.peers[peer].pending = Some(Pending {
            nonce,
            sent_ms: now_ms,
            port,
            wanted,
            retried: false,
            checked: false,
        });
        Some(nonce)
    }

    fn send_request(
        &self,
        members: &impl Membership,
        peer: usize,
        pending: &Pending,
        with_cert: bool,
        send: &mut dyn FnMut(Mac, &[u8]),
    ) {
        let p = &self.peers[peer];
        let own = members.own_cert();
        let fingerprint = own.fingerprint();
        let sender = if with_cert {
            wire::Sender::Cert(*own)
        } else {
            wire::Sender::Fingerprint(fingerprint)
        };
        let mut out = wire::Writer::control(p.iface);
        wire::KeyReq {
            target_port: pending.port,
            wanted: pending.wanted,
            req_nonce: pending.nonce,
            sender,
        }
        .write(&mut out);
        send(p.mac, out.bytes());
    }

    #[allow(clippy::too_many_arguments)]
    fn data<'a>(
        &mut self,
        members: &impl Membership,
        iface: u8,
        dst: Mac,
        src: Mac,
        data: wire::Data<'_>,
        now_ms: u64,
        scratch: &'a mut [u8],
        send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Result<Opened<'a>, Refusal> {
        let wire::Data {
            tci,
            port,
            key_id,
            counter,
            ciphertext,
            icv,
        } = data;
        let nonce = nonce(key_id, counter);
        let aad = aad(dst, src, tci, key_id, counter);

        if src == self.mac {
            // Never stops transmit: anyone can replay our frames at us, and
            // any neighbour holds the key to forge one.
            let sender = self
                .interfaces
                .iter()
                .flatten()
                .map(|i| i.sender)
                .find(|s| s.id == key_id)
                .ok_or(Refusal::NoSa)?;
            if counter < sender.next {
                return Err(Refusal::SelfEcho);
            }
            open(&sender.key, &nonce, &aad, ciphertext, icv, scratch)?;
            return Err(Refusal::Clone);
        }

        let same_key = |s: &Sa| s.mac == src && s.port == port && s.id == key_id;
        let Some(sa) = self.sas.iter().find(|s| s.iface == iface && same_key(s)) else {
            let superseded = self
                .sas
                .iter()
                .any(|s| s.iface == iface && s.mac == src && s.port == port && s.stale == key_id);
            if !superseded && members.neighbor(iface, src).is_some() {
                let peer = self.peer(iface, src, now_ms).ok_or(Refusal::TableFull)?;
                if !self.sas.iter().any(|s| s.iface == iface && s.mac == src) {
                    self.peers[peer].wanted_ms = Some(now_ms);
                }
                if self.new_request(peer, port, key_id, now_ms).is_some()
                    && let Some(pending) = self.peers[peer].pending
                {
                    let with_cert = !self.peers[peer].exchanged;
                    self.send_request(members, peer, &pending, with_cert, send);
                }
            }
            return Err(Refusal::NoSa);
        };
        // One key held on two interfaces must not deliver a frame twice.
        if self
            .sas
            .iter()
            .any(|s| same_key(s) && !s.window.accepts(counter))
        {
            return Err(Refusal::Late);
        }
        let key = sa.key;
        let opened = open(&key, &nonce, &aad, ciphertext, icv, scratch)?;
        // Only an authenticated frame moves a window.
        for s in self.sas.iter_mut().filter(|s| same_key(s)) {
            s.window.mark(counter);
        }
        for p in self.peers.iter_mut().filter(|p| p.mac == src) {
            p.sealed = true;
        }
        Ok(opened)
    }

    /// The sender of a key message, proven to be `src`: its fingerprint and
    /// pairwise key. `Ok(None)` when it sent no certificate and none is cached.
    fn identify(
        &self,
        members: &mut impl Membership,
        iface: u8,
        src: Mac,
        sender: &wire::Sender,
    ) -> Result<Option<Identity>, Refusal> {
        let cert = match sender {
            wire::Sender::Fingerprint(f) => {
                return Ok(members
                    .neighbor(iface, src)
                    .filter(|n| n.fingerprint == *f)
                    .map(|n| (*f, n.key)));
            }
            wire::Sender::Cert(cert) => cert,
        };
        if cert.node_mac != src.0 {
            return Err(Refusal::Untrusted);
        }
        let fingerprint = cert.fingerprint();
        if let Some(n) = members
            .neighbor(iface, src)
            .filter(|n| n.fingerprint == fingerprint)
        {
            return Ok(Some((fingerprint, n.key)));
        }
        if !members.verify(cert) {
            return Err(Refusal::Untrusted);
        }
        let key = members.agree(&cert.x_pubkey).ok_or(Refusal::Untrusted)?;
        if members.neighbor(iface, src).is_some() {
            members.admit(cert, key);
        }
        Ok(Some((fingerprint, key)))
    }

    /// Wrap this node's key for `iface` under a fresh `resp_nonce` and write
    /// the `KeyResp`.
    #[allow(clippy::too_many_arguments)]
    fn respond(
        &mut self,
        members: &impl Membership,
        iface: u8,
        to: Mac,
        to_fingerprint: &[u8; 8],
        pairwise: &[u8; 32],
        req_nonce: [u8; 16],
        with_cert: bool,
        want: Option<[u8; 16]>,
    ) -> Result<wire::Writer, Refusal> {
        let sender = self.interface(iface).ok_or(Refusal::BadTag)?.sender;
        let own = members.own_cert();
        let fingerprint = own.fingerprint();
        let mut resp_nonce = [0u8; 16];
        self.entropy.fill(&mut resp_nonce);
        let wrapping = wrap_key(
            pairwise,
            self.mac,
            to,
            &fingerprint,
            to_fingerprint,
            &req_nonce,
            &resp_nonce,
            iface,
            sender.id,
        );
        let mut out = wire::Writer::control(iface);
        wire::KeyResp::write_header(
            &mut out,
            &req_nonce,
            &resp_nonce,
            &if with_cert {
                wire::Sender::Cert(*own)
            } else {
                wire::Sender::Fingerprint(fingerprint)
            },
            iface,
            sender.id,
            sender.next,
            want.as_ref(),
        );
        // The zero nonce is safe only because `wrapping` is single-use.
        let mut wrapped = sender.key;
        let tag = aead::seal_in_place(&wrapping, &[0; 12], out.bytes(), &mut wrapped)
            .map_err(|_| Refusal::TooLong)?;
        out.put(&wrapped);
        out.put(&tag);
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn key_req(
        &mut self,
        members: &mut impl Membership,
        iface: u8,
        src: Mac,
        src_port: u8,
        m: wire::KeyReq,
        now_ms: u64,
        send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Result<(), Refusal> {
        if m.target_port != iface {
            return Err(Refusal::Unsolicited);
        }
        // Spend no signature check on a neighbour we could not answer.
        if let Some(p) = self.peers.iter().find(|p| p.iface == iface && p.mac == src) {
            if p.answered == Some(m.req_nonce) {
                return Err(Refusal::Unsolicited);
            }
            if self.interface(iface).is_some_and(|i| i.answers == 0) {
                return Err(Refusal::RateLimited);
            }
        }
        let known = members.neighbor(iface, src);
        let stranger = matches!(m.sender, wire::Sender::Cert(_)) && known.is_none();
        if stranger && self.interface(iface).is_some_and(|i| i.strangers == 0) {
            return Err(Refusal::RateLimited);
        }
        // A certificate we do not hold costs a signature check: pay for it
        // from the budget its answer spends, before making it.
        let checking = matches!(&m.sender, wire::Sender::Cert(c)
            if c.node_mac == src.0
                && known.is_none_or(|n| n.fingerprint != c.fingerprint()));
        if checking {
            if !stranger {
                self.peer(iface, src, now_ms).ok_or(Refusal::TableFull)?;
            }
            let i = self.interfaces[usize::from(iface)]
                .as_mut()
                .ok_or(Refusal::BadTag)?;
            if stranger {
                i.strangers = 0;
            } else {
                i.answers = i.answers.checked_sub(1).ok_or(Refusal::RateLimited)?;
            }
        }
        let Some((fingerprint, pairwise)) = self.identify(members, iface, src, &m.sender)? else {
            let i = self.interfaces[usize::from(iface)]
                .as_mut()
                .ok_or(Refusal::BadTag)?;
            i.need_certs = i.need_certs.checked_sub(1).ok_or(Refusal::RateLimited)?;
            let mut out = wire::Writer::control(iface);
            wire::write_need_cert(&mut out, &m.req_nonce);
            send(src, out.bytes());
            return Ok(());
        };
        if stranger {
            // Member certificates are public, so this may be a replay: answer,
            // but give it no slot, no budget and no request of ours.
            if let Some(i) = self.interfaces[usize::from(iface)].as_mut() {
                i.strangers = 0;
            }
            let out = self.respond(
                members,
                iface,
                src,
                &fingerprint,
                &pairwise,
                m.req_nonce,
                true,
                None,
            )?;
            send(src, out.bytes());
            return Ok(());
        }
        let peer = self.peer(iface, src, now_ms).ok_or(Refusal::TableFull)?;
        let i = self.interfaces[usize::from(iface)]
            .as_mut()
            .ok_or(Refusal::BadTag)?;
        if !checking {
            i.answers = i.answers.checked_sub(1).ok_or(Refusal::RateLimited)?;
        }
        let max_frame = i.config.max_frame;
        self.peers[peer].answered = Some(m.req_nonce);
        let with_cert = matches!(m.sender, wire::Sender::Cert(_));

        // Ask for theirs in the same breath if we hold none.
        let have = self
            .sas
            .iter()
            .any(|s| s.iface == iface && s.mac == src && s.port == src_port);
        let want = if have {
            None
        } else {
            self.new_request(peer, src_port, 0, now_ms)
        };
        let fits = |len: usize| wire::LINK_HEADER + len <= max_frame;
        let mut out = self.respond(
            members,
            iface,
            src,
            &fingerprint,
            &pairwise,
            m.req_nonce,
            with_cert,
            want,
        )?;
        let separate = want.is_some() && !fits(out.bytes().len());
        if separate {
            out = self.respond(
                members,
                iface,
                src,
                &fingerprint,
                &pairwise,
                m.req_nonce,
                with_cert,
                None,
            )?;
        }
        send(src, out.bytes());
        if separate && let Some(pending) = self.peers[peer].pending {
            let with_cert = !self.peers[peer].exchanged;
            self.send_request(members, peer, &pending, with_cert, send);
        }
        Ok(())
    }

    fn key_resp(
        &mut self,
        members: &mut impl Membership,
        iface: u8,
        src: Mac,
        m: wire::KeyResp<'_>,
        send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Result<(), Refusal> {
        // Only the newest outstanding request installs, and only once.
        let (peer, pending) = self
            .peers
            .iter()
            .enumerate()
            .find(|(_, p)| p.iface == iface && p.mac == src)
            .and_then(|(n, p)| Some((n, p.pending?)))
            .filter(|(_, r)| r.nonce == m.req_nonce)
            .ok_or(Refusal::Unsolicited)?;
        // Its nonce is in the clear until the answer lands: one signature
        // check per request, for a certificate we do not hold.
        if let wire::Sender::Cert(c) = &m.sender
            && c.node_mac == src.0
            && members
                .neighbor(iface, src)
                .is_none_or(|n| n.fingerprint != c.fingerprint())
        {
            if pending.checked {
                return Err(Refusal::RateLimited);
            }
            if let Some(p) = self.peers[peer].pending.as_mut() {
                p.checked = true;
            }
        }
        let Some((fingerprint, pairwise)) = self.identify(members, iface, src, &m.sender)? else {
            // It renewed: send our certificate next time and get its.
            self.peers[peer].exchanged = false;
            return Err(Refusal::Untrusted);
        };
        let own = members.own_cert().fingerprint();
        let wrapping = wrap_key(
            &pairwise,
            src,
            self.mac,
            &fingerprint,
            &own,
            &m.req_nonce,
            &m.resp_nonce,
            m.port,
            m.key_id,
        );
        let mut key = *m.wrapped;
        aead::open_in_place(&wrapping, &[0; 12], m.header, &mut key, m.tag)
            .map_err(|_| Refusal::NotValid)?;
        self.peers[peer].pending = None;
        self.peers[peer].exchanged = true;
        self.install(iface, src, fingerprint, key, &m, pending.wanted)?;

        if let Some(want) = m.want {
            let i = self.interfaces[usize::from(iface)]
                .as_mut()
                .ok_or(Refusal::BadTag)?;
            i.answers = i.answers.checked_sub(1).ok_or(Refusal::RateLimited)?;
            let out = self.respond(
                members,
                iface,
                src,
                &fingerprint,
                &pairwise,
                want,
                false,
                None,
            )?;
            send(src, out.bytes());
        }
        Ok(())
    }

    /// Install `key`, retiring an older one from the same sender port. A full
    /// table or quota refuses the new key and evicts nothing.
    fn install(
        &mut self,
        iface: u8,
        mac: Mac,
        fingerprint: [u8; 8],
        key: [u8; 32],
        m: &wire::KeyResp<'_>,
        wanted: u32,
    ) -> Result<(), Refusal> {
        let same = |s: &Sa| s.mac == mac && s.port == m.port;
        let stale = if wanted == m.key_id { 0 } else { wanted };
        // The same key held on another interface brings its window along.
        let mut window = self
            .sas
            .iter()
            .filter(|s| same(s) && s.id == m.key_id)
            .max_by_key(|s| s.iface == iface)
            .map_or_else(Window::default, |s| s.window);
        window.raise_floor(m.floor);
        if let Some(s) = self.sas.iter_mut().find(|s| s.iface == iface && same(s)) {
            if s.id != m.key_id {
                s.stale = if stale != 0 { stale } else { s.id };
            }
            (s.key, s.id, s.window, s.fingerprint) = (key, m.key_id, window, fingerprint);
            return Ok(());
        }
        if self.sas.iter().filter(|s| s.mac == mac).count() >= QUOTA {
            return Err(Refusal::TableFull);
        }
        self.sas
            .push(Sa {
                mac,
                iface,
                port: m.port,
                key,
                id: m.key_id,
                stale,
                window,
                fingerprint,
            })
            .map_err(|_| Refusal::TableFull)
    }

    fn need_cert(
        &mut self,
        members: &impl Membership,
        iface: u8,
        src: Mac,
        req_nonce: [u8; 16],
        now_ms: u64,
        send: &mut dyn FnMut(Mac, &[u8]),
    ) -> Result<(), Refusal> {
        let (peer, mut pending) = self
            .peers
            .iter()
            .enumerate()
            .find(|(_, p)| p.iface == iface && p.mac == src)
            .and_then(|(n, p)| Some((n, p.pending?)))
            .filter(|(_, r)| r.nonce == req_nonce && !r.retried)
            .ok_or(Refusal::Unsolicited)?;
        // Free, but once per request, so it costs at most double the budget.
        // The nonce stays: a `NeedCert` is unauthenticated, and a new one
        // would void the answer already on its way. `K_wrap` stays single-use
        // because the answer draws a fresh `resp_nonce`.
        (pending.retried, pending.sent_ms) = (true, now_ms);
        self.peers[peer].pending = Some(pending);
        self.peers[peer].exchanged = false;
        self.send_request(members, peer, &pending, true, send);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wrapping key and a directed-frame tag under one pairwise secret are
    /// unrelated (design 27 §11), and every input to the wrap changes it.
    #[test]
    fn the_wrap_key_is_separate_from_the_frame_tag_and_binds_its_inputs() {
        let (w, a, b) = ([7u8; 32], Mac([2; 6]), Mac([4; 6]));
        let k = wrap_key(&w, a, b, &[1; 8], &[2; 8], &[3; 16], &[4; 16], 0, 5);
        let tag = wayfinder_auth::frame_tag(&w, 5, &a.0, &b.0);
        assert_ne!(k[..16], tag);
        for other in [
            wrap_key(&w, b, a, &[1; 8], &[2; 8], &[3; 16], &[4; 16], 0, 5),
            wrap_key(&w, a, b, &[2; 8], &[1; 8], &[3; 16], &[4; 16], 0, 5),
            wrap_key(&w, a, b, &[1; 8], &[2; 8], &[4; 16], &[3; 16], 0, 5),
            wrap_key(&w, a, b, &[1; 8], &[2; 8], &[3; 16], &[4; 16], 1, 5),
            wrap_key(&w, a, b, &[1; 8], &[2; 8], &[3; 16], &[4; 16], 0, 6),
        ] {
            assert_ne!(k, other);
        }
    }

    /// At 2^32 - 1 the sender mints a new key rather than wrapping.
    #[test]
    fn an_exhausted_counter_mints_a_new_key() {
        struct Count(u8);
        impl Entropy for Count {
            fn fill(&mut self, out: &mut [u8]) {
                self.0 += 1;
                out.fill(self.0);
            }
        }
        let mut sec: LinkSec<Count, 1, 1> = LinkSec::new(Mac([2; 6]), Count(0));
        // A table sized for one interface refuses a second.
        let mut one: LinkSec<Count, 1, 1, 1> = LinkSec::new(Mac([2; 6]), Count(0));
        let config = LinkConfig {
            refill_ms: 1,
            max_frame: 512,
        };
        assert!(one.enable(0, config));
        assert!(!one.enable(1, config));
        sec.enable(
            0,
            LinkConfig {
                refill_ms: 1,
                max_frame: 512,
            },
        );
        let old = sec.key_id(0);
        if let Some(i) = sec.interfaces[0].as_mut() {
            i.sender.next = u32::MAX;
        }
        let mut out = [0u8; 64];
        sec.seal(0, Mac::BROADCAST, 1, b"x", &mut out).unwrap();
        assert_ne!(sec.key_id(0), old);
        assert_eq!(out[5..9], [0; 4]);
    }
}
