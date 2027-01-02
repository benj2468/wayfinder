//! The WireGuard key swap (design 70 §6): which peer keys a node holds, when it
//! asks for one, and how often it answers.
//!
//! Pure state: no I/O and no clock. Every call takes `now`, a monotonic time
//! since any fixed instant, and returns what the caller should send.

use core::time::Duration;

use heapless::Deque;
use interfaces::frame::Mac;

use crate::Keypair;
use crate::SignedWgKey;
use crate::VerifiedCert;
use crate::WgKeyMsg;

/// Frames held for a member while its key is fetched; the oldest is dropped
/// when a 17th arrives.
pub const MEMBER_QUEUE: usize = 16;

/// The frames waiting for one member, oldest first.
pub type Waiting<F> = Deque<F, MEMBER_QUEUE>;

/// A `KeyReq` or `KeyAns` to send, as the inner payload of a `0x88B6` frame.
pub type Message = [u8; WgKeyMsg::LEN];

/// Which of the two swap messages to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Req,
    Ans,
}

/// This node's WireGuard key for one mesh: the private half, and the public
/// half signed once by the identity key ([`Keypair::signed_wg_key`]), since
/// neither changes while the node is in the mesh.
pub struct OwnWgKey {
    mesh_id: u32,
    secret: [u8; 32],
    signed: SignedWgKey,
}

impl OwnWgKey {
    /// Derive from the identity seed and sign for `mesh_id`, under the address
    /// the seed's identity derives.
    pub fn new(seed: &[u8; Keypair::SEED_LEN], mesh_id: u32) -> Self {
        let identity = Keypair::from_seed(seed);
        Self {
            mesh_id,
            secret: identity.wg_secret(),
            signed: identity.signed_wg_key(mesh_id),
        }
    }

    /// The mesh the public key is signed for.
    pub fn mesh_id(&self) -> u32 {
        self.mesh_id
    }

    /// The private key, for the WireGuard session only. It must never be
    /// logged, stored or sent.
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret
    }

    /// The public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.signed.wg_pubkey
    }

    /// This node's `KeyReq` or `KeyAns`.
    fn message(&self, kind: KeyKind) -> Message {
        match kind {
            KeyKind::Req => WgKeyMsg::Req(self.signed),
            KeyKind::Ans => WgKeyMsg::Ans(self.signed),
        }
        .encode()
    }
}

/// Waits after the first send and each of the three resends. The last one is
/// how long the third resend has to be answered before the request gives up.
const RETRY_WAITS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(4),
];

/// After a request gave up, the least time between two requests to one member.
const AFTER_GIVE_UP: Duration = Duration::from_secs(60);

/// The least time between two answers to one member.
const ANSWER_SPACING: Duration = Duration::from_secs(10);

/// What happens to user frames when a member does not answer (design 70 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Never send user data unencrypted: the frames are dropped and counted.
    Strict,
    /// Upgrading a mesh: the frames are handed back to be sent plain.
    Check,
}

/// What to do with a frame for a member.
#[derive(Debug)]
pub enum Outgoing<F> {
    /// The member's key is held: seal the frame under it.
    Seal {
        /// The member's verified WireGuard public key.
        peer_key: [u8; 32],
        /// The frame given to [`KeySwap::send`].
        frame: F,
    },
    /// The frame is queued until the key arrives. Send `request` if present.
    Queued {
        /// A `KeyReq` for the member.
        request: Option<Message>,
    },
    /// The mode is [`Mode::Check`], the member is not tracked or did not
    /// answer, and it never encrypted.
    Plain(F),
    /// Refused: as above, under [`Mode::Strict`] or to a member that has
    /// encrypted.
    Dropped,
}

/// What to do with a WireGuard handshake from a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handshake {
    /// The member's key is held: give the handshake to the session under it.
    Proceed {
        /// The member's verified WireGuard public key.
        peer_key: [u8; 32],
    },
    /// Drop it; the peer's WireGuard retries. Send `request` if present.
    Drop {
        /// A `KeyReq` for the member.
        request: Option<Message>,
    },
}

/// What a received key message led to.
#[derive(Debug)]
pub struct Received<F> {
    /// A `KeyAns` to send back.
    pub answer: Option<Message>,
    /// The member's key differs from the one held: reset its session.
    pub key_changed: bool,
    /// Frames that were waiting, now to be sealed under [`KeySwap::peer_key`].
    pub ready: Waiting<F>,
}

impl<F> Default for Received<F> {
    fn default() -> Self {
        Self {
            answer: None,
            key_changed: false,
            ready: Deque::new(),
        }
    }
}

/// A timer that came due.
#[derive(Debug)]
pub enum Due<F> {
    /// Resend the `KeyReq` to `dst`.
    Request {
        /// The member.
        dst: Mac,
        /// The `KeyReq`.
        request: Message,
    },
    /// Send the `KeyAns` to `dst`: its request waited for the budget.
    Answer {
        /// The member.
        dst: Mac,
        /// The `KeyAns`.
        answer: Message,
    },
    /// The request to `dst` gave up.
    GaveUp {
        /// The member.
        dst: Mac,
        /// The waiting frames, to send plain. Empty under [`Mode::Strict`],
        /// and for a member that has encrypted: they are dropped and counted.
        plain: Waiting<F>,
    },
}

/// Counts of what the swap refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwapStats {
    /// Payloads that are not a `KeyReq` or `KeyAns`.
    pub malformed: u64,
    /// Key messages from a MAC with no certificate, or that did not verify.
    pub unverified: u64,
    /// Verified requests not answered on arrival, by the budget or spacing. One
    /// the budget held back may still be answered later from [`KeySwap::poll`].
    pub unanswered: u64,
    /// User frames dropped: no certificate, a full queue, no answer under
    /// [`Mode::Strict`] or from a member that has encrypted, or their member
    /// removed.
    pub frames_dropped: u64,
}

/// Where the request to one member stands.
#[derive(Debug, Clone, Copy)]
enum Request {
    Idle,
    InFlight { sends: usize, due: Duration },
    GaveUp,
}

struct Member<F> {
    mac: Mac,
    ed_pubkey: [u8; 32],
    /// The verified key and its signature.
    key: Option<([u8; 32], [u8; 64])>,
    request: Request,
    requested_at: Duration,
    answered_at: Option<Duration>,
    /// A verified request the budget left unanswered, to answer from
    /// [`KeySwap::poll`] when its turn comes.
    asked: bool,
    waiting: Waiting<F>,
}

impl<F> Member<F> {
    /// A frame or handshake wants this member's key: the `KeyReq` to send, if
    /// one is due.
    fn trigger(&mut self, now: Duration, own: &OwnWgKey) -> Option<Message> {
        let sends = match self.request {
            Request::Idle => 1,
            // One request, with no resends.
            Request::GaveUp if now.saturating_sub(self.requested_at) >= AFTER_GIVE_UP => {
                RETRY_WAITS.len()
            }
            Request::GaveUp | Request::InFlight { .. } => return None,
        };
        self.requested_at = now;
        self.request = Request::InFlight {
            sends,
            due: now + RETRY_WAITS[sends - 1],
        };
        Some(own.message(KeyKind::Req))
    }
}

/// Whether member `m` may be answered at `now` (design 70 §6: once in 10 s).
fn spaced<F>(m: &Member<F>, now: Duration) -> bool {
    m.answered_at
        .is_none_or(|at| now.saturating_sub(at) >= ANSWER_SPACING)
}

/// [`SignedWgKey::verify`] reads only the MAC and identity key of a certificate; the
/// table keeps just those two.
const UNUSED_CERT: VerifiedCert = VerifiedCert {
    mac: Mac([0; 6]),
    ed_pubkey: [0; 32],
    x_pubkey: [0; 32],
    not_before: 0,
    not_after: 0,
    admin: false,
    viewer: false,
    user: false,
    member: false,
};

/// The key swap with up to `N` members, holding frames of type `F` while a
/// key is fetched.
///
/// A member is known only through [`upsert_member`](Self::upsert_member), with
/// its verified certificate, and its key is held only once the signature on it
/// verified, so [`peer_key`](Self::peer_key) is the sole source of a key to
/// start a handshake with. Large: a host should box it.
pub struct KeySwap<F, const N: usize> {
    own: OwnWgKey,
    mode: Mode,
    refill: Duration,
    /// Answers spent and not yet refilled, out of one per tracked member.
    spent: usize,
    refilled_at: Duration,
    members: heapless::Vec<Member<F>, N>,
    /// Every MAC a key verified for, kept after the member is removed.
    encrypted: heapless::Vec<Mac, N>,
    /// `encrypted` had no room, so any MAC may be one that encrypted.
    // shortcut: fails closed after N distinct members in one boot; grow the
    // record apart from N if a mesh churns that much.
    encrypted_overflow: bool,
    stats: SwapStats,
}

impl<F, const N: usize> KeySwap<F, N> {
    /// `answer_refill` is how often one spent answer comes back: a minute on a
    /// radio link, a second on UDP and Ethernet.
    pub fn new(own: OwnWgKey, mode: Mode, answer_refill: Duration) -> Self {
        Self {
            own,
            mode,
            refill: answer_refill.max(Duration::from_millis(1)),
            spent: 0,
            refilled_at: Duration::ZERO,
            members: heapless::Vec::new(),
            encrypted: heapless::Vec::new(),
            encrypted_overflow: false,
            stats: SwapStats::default(),
        }
    }

    /// Track the holder of a verified certificate. `false` if the table is full.
    pub fn upsert_member(&mut self, cert: &VerifiedCert) -> bool {
        let fresh = Member {
            mac: cert.mac,
            ed_pubkey: cert.ed_pubkey,
            key: None,
            request: Request::Idle,
            requested_at: Duration::ZERO,
            answered_at: None,
            asked: false,
            waiting: Deque::new(),
        };
        match self.members.iter_mut().find(|m| m.mac == cert.mac) {
            // A renewal keeps the identity, and so the key signed by it.
            Some(m) if m.ed_pubkey == cert.ed_pubkey => true,
            Some(m) => {
                self.stats.frames_dropped += m.waiting.len() as u64;
                *m = fresh;
                true
            }
            None => self.members.push(fresh).is_ok(),
        }
    }

    /// Forget a member that was revoked or whose adverts timed out: its key and
    /// waiting frames go. `true` if it was tracked; the caller drops its session.
    pub fn remove_member(&mut self, mac: Mac) -> bool {
        let Some(i) = self.members.iter().position(|m| m.mac == mac) else {
            return false;
        };
        let member = self.members.swap_remove(i);
        self.stats.frames_dropped += member.waiting.len() as u64;
        // Or the next members to join would start in debt.
        self.spent = self.spent.min(self.members.len());
        true
    }

    /// The member's verified WireGuard public key, if held.
    pub fn peer_key(&self, mac: Mac) -> Option<[u8; 32]> {
        self.members
            .iter()
            .find(|m| m.mac == mac)?
            .key
            .map(|(key, _)| key)
    }

    /// What was refused so far.
    pub fn stats(&self) -> SwapStats {
        self.stats
    }

    /// Whether design 70 §7 lets user data to `mac` go unencrypted.
    fn may_send_plain(&self, mac: Mac) -> bool {
        self.mode == Mode::Check && !self.encrypted_overflow && !self.encrypted.contains(&mac)
    }

    /// A frame to `dst` that cannot be sealed.
    fn unsealed(&mut self, dst: Mac, frame: F) -> Outgoing<F> {
        if self.may_send_plain(dst) {
            return Outgoing::Plain(frame);
        }
        self.stats.frames_dropped += 1;
        Outgoing::Dropped
    }

    /// A user frame from the host for `dst`.
    pub fn send(&mut self, now: Duration, dst: Mac, frame: F) -> Outgoing<F> {
        let Some(m) = self.members.iter_mut().find(|m| m.mac == dst) else {
            return self.unsealed(dst, frame);
        };
        if let Some((peer_key, _)) = m.key {
            return Outgoing::Seal { peer_key, frame };
        }
        let request = m.trigger(now, &self.own);
        if matches!(m.request, Request::GaveUp) {
            return self.unsealed(dst, frame);
        }
        if m.waiting.is_full() {
            m.waiting.pop_front();
            self.stats.frames_dropped += 1;
        }
        // Cannot fail: room was just made.
        let _ = m.waiting.push_back(frame);
        Outgoing::Queued { request }
    }

    /// A WireGuard handshake arrived from `src`.
    pub fn handshake_from(&mut self, now: Duration, src: Mac) -> Handshake {
        let Some(m) = self.members.iter_mut().find(|m| m.mac == src) else {
            return Handshake::Drop { request: None };
        };
        match m.key {
            Some((peer_key, _)) => Handshake::Proceed { peer_key },
            None => Handshake::Drop {
                request: m.trigger(now, &self.own),
            },
        }
    }

    /// A `0x88B6` payload from `src` that is not a WireGuard message.
    pub fn receive(&mut self, now: Duration, src: Mac, payload: &[u8]) -> Received<F> {
        let mut out = Received::default();
        let Ok(msg) = WgKeyMsg::parse(payload) else {
            self.stats.malformed += 1;
            return out;
        };
        let Some(i) = self.members.iter().position(|m| m.mac == src) else {
            self.stats.unverified += 1;
            return out;
        };
        // Verified before anything is spent, so a forgery costs no budget.
        // Ed25519 signing is deterministic, so a member's later messages, and
        // replays of them, are the held pair and need no second verification.
        let (is_req, key) = match msg {
            WgKeyMsg::Req(key) => (true, key),
            WgKeyMsg::Ans(key) => (false, key),
        };
        let m = &mut self.members[i];
        let pair = (key.wg_pubkey, key.signature);
        if m.key != Some(pair) {
            let cert = VerifiedCert {
                mac: m.mac,
                ed_pubkey: m.ed_pubkey,
                ..UNUSED_CERT
            };
            let mesh_id = self.own.mesh_id();
            if key.verify(mesh_id, &cert).is_err() {
                self.stats.unverified += 1;
                return out;
            }
            out.key_changed = m.key.is_some_and(|(held, _)| held != key.wg_pubkey);
            m.key = Some(pair);
            if !self.encrypted.contains(&src) && self.encrypted.push(src).is_err() {
                self.encrypted_overflow = true;
            }
        }
        m.request = Request::Idle;
        core::mem::swap(&mut out.ready, &mut m.waiting);

        if !is_req {
            // It answered our request, which carried our key.
            m.asked = false;
            return out;
        }
        if !spaced(m, now) {
            self.stats.unanswered += 1;
            return out;
        }
        m.asked = true;
        match self.next_answer(now) {
            Some(j) if j == i => out.answer = Some(self.answer(now, i)),
            // Another member waits longer and gets the answer from `poll`, so a
            // replay of one member's request cannot starve the rest (wf-w7vc).
            _ => self.stats.unanswered += 1,
        }
        out
    }

    /// The member the budget answers next, if the budget has one: of the
    /// spaced members waiting, the one answered longest ago.
    fn next_answer(&mut self, now: Duration) -> Option<usize> {
        let refills = now.saturating_sub(self.refilled_at).as_nanos() / self.refill.as_nanos();
        let refills = u32::try_from(refills).unwrap_or(u32::MAX);
        self.spent = self.spent.saturating_sub(refills as usize);
        self.refilled_at += self.refill.saturating_mul(refills);
        if self.spent >= self.members.len() {
            return None;
        }
        // `None`, never answered, sorts first; a tie goes to the first in the table.
        self.members
            .iter()
            .enumerate()
            .filter(|(_, m)| m.asked && spaced(m, now))
            .min_by_key(|(_, m)| m.answered_at)
            .map(|(i, _)| i)
    }

    /// Spend one answer on member `i`.
    fn answer(&mut self, now: Duration, i: usize) -> Message {
        // A full budget banks no time toward the next refill.
        if self.spent == 0 {
            self.refilled_at = now;
        }
        self.spent += 1;
        let m = &mut self.members[i];
        m.answered_at = Some(now);
        m.asked = false;
        self.own.message(KeyKind::Ans)
    }

    /// The next timer due at `now`. Call until `None`, at least once a second.
    pub fn poll(&mut self, now: Duration) -> Option<Due<F>> {
        if let Some(i) = self.next_answer(now) {
            let answer = self.answer(now, i);
            return Some(Due::Answer {
                dst: self.members[i].mac,
                answer,
            });
        }
        for i in 0..self.members.len() {
            let may_send_plain = self.may_send_plain(self.members[i].mac);
            let m = &mut self.members[i];
            let Request::InFlight { sends, due } = m.request else {
                continue;
            };
            if now < due {
                continue;
            }
            if let Some(wait) = RETRY_WAITS.get(sends) {
                m.request = Request::InFlight {
                    sends: sends + 1,
                    due: now + *wait,
                };
                m.requested_at = now;
                return Some(Due::Request {
                    dst: m.mac,
                    request: self.own.message(KeyKind::Req),
                });
            }
            m.request = Request::GaveUp;
            let mut plain = Deque::new();
            if may_send_plain {
                core::mem::swap(&mut plain, &mut m.waiting);
            } else {
                self.stats.frames_dropped += m.waiting.len() as u64;
                m.waiting.clear();
            }
            return Some(Due::GaveUp { dst: m.mac, plain });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Authority;
    use crate::Clocked;
    use crate::Keypair;

    const MESH: u32 = 7;
    const REFILL: Duration = Duration::from_secs(60);

    type Swap = KeySwap<u8, 4>;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn cert(seed: u8) -> VerifiedCert {
        let authority = Authority::from_seed(&[1; 32], MESH);
        let k = Keypair::from_seed(&[seed; 32]);
        let cert = authority.issue_cert(k.derived_mac(), k.ed_pubkey(), k.x_pubkey(), 0, 1000);
        authority
            .trust_anchor()
            .verify_cert(&cert, Clocked::At(1))
            .unwrap()
    }

    fn mac(seed: u8) -> Mac {
        cert(seed).mac
    }

    fn own(seed: u8) -> OwnWgKey {
        OwnWgKey::new(&[seed; 32], MESH)
    }

    /// Node `seed`, tracking `peers`.
    fn node(seed: u8, mode: Mode, peers: &[u8]) -> Swap {
        let mut s = Swap::new(own(seed), mode, REFILL);
        for p in peers {
            assert!(s.upsert_member(&cert(*p)));
        }
        s
    }

    fn req(seed: u8) -> Message {
        own(seed).message(KeyKind::Req)
    }

    fn ans(seed: u8) -> Message {
        own(seed).message(KeyKind::Ans)
    }

    fn request_of(out: Outgoing<u8>) -> Option<Message> {
        match out {
            Outgoing::Queued { request } => request,
            other => panic!("expected queued, got {other:?}"),
        }
    }

    /// The first frame triggers one request; the next ones only queue. The
    /// answer releases them, and later frames are sealed with no more requests.
    #[test]
    fn a_key_is_fetched_once_before_anything_is_sealed() {
        let mut a = node(2, Mode::Strict, &[3]);
        let mut b = node(3, Mode::Strict, &[2]);
        let request = request_of(a.send(secs(0), mac(3), 10)).unwrap();
        assert_eq!(request, req(2));
        assert!(request_of(a.send(secs(0), mac(3), 11)).is_none());
        assert_eq!(a.peer_key(mac(3)), None);

        let got = b.receive(secs(0), mac(2), &request);
        assert_eq!(b.peer_key(mac(2)), Some(own(2).public_key()));
        let answer = got.answer.unwrap();
        assert_eq!(answer, ans(3));

        let mut got = a.receive(secs(0), mac(3), &answer);
        assert_eq!(got.answer, None);
        assert!(!got.key_changed);
        assert_eq!(got.ready.pop_front(), Some(10));
        assert_eq!(got.ready.pop_front(), Some(11));
        assert!(matches!(
            a.send(secs(1), mac(3), 12),
            Outgoing::Seal { peer_key, frame: 12 } if peer_key == own(3).public_key()
        ));
        assert!(a.poll(secs(100)).is_none());
    }

    /// A handshake from a member whose key is not held is dropped and asked
    /// after; it proceeds only once a verified key is held.
    #[test]
    fn a_handshake_never_starts_without_a_verified_key() {
        let mut a = node(2, Mode::Strict, &[3]);
        assert_eq!(
            a.handshake_from(secs(0), mac(3)),
            Handshake::Drop {
                request: Some(req(2))
            }
        );
        // signed by another node, so it does not verify for 3
        a.receive(secs(0), mac(3), &ans(4));
        assert_eq!(a.stats().unverified, 1);
        assert_eq!(
            a.handshake_from(secs(0), mac(3)),
            Handshake::Drop { request: None }
        );
        a.receive(secs(0), mac(3), &ans(3));
        assert_eq!(
            a.handshake_from(secs(0), mac(3)),
            Handshake::Proceed {
                peer_key: own(3).public_key()
            }
        );
        // and a stranger gets neither a handshake nor a request
        assert_eq!(
            a.handshake_from(secs(0), mac(9)),
            Handshake::Drop { request: None }
        );
    }

    /// A request that does not verify against its src's certificate, comes
    /// from no member, or is not a key message, gets no answer.
    #[test]
    fn bad_requests_get_no_answer() {
        let mut a = node(2, Mode::Strict, &[3]);
        let mut tampered = req(3);
        tampered[50] ^= 1;
        assert_eq!(a.receive(secs(0), mac(3), &tampered).answer, None);
        assert_eq!(a.receive(secs(0), mac(3), &req(4)).answer, None);
        assert_eq!(a.receive(secs(0), mac(4), &req(4)).answer, None);
        assert_eq!(a.receive(secs(0), mac(3), &[9; 100]).answer, None);
        assert_eq!(a.stats().unverified, 3);
        assert_eq!(a.stats().malformed, 1);
        assert_eq!(a.peer_key(mac(3)), None);
        // none of them spent the budget
        assert!(a.receive(secs(0), mac(3), &req(3)).answer.is_some());
    }

    /// Resent after 1 s, 2 s and 4 s, then given up: strict drops the waiting
    /// frames, and then one request a minute while frames keep coming.
    #[test]
    fn an_unanswered_request_is_resent_three_times_then_given_up() {
        let mut a = node(2, Mode::Strict, &[3]);
        request_of(a.send(secs(0), mac(3), 1)).unwrap();
        for (before, at) in [(0, 1), (2, 3), (6, 7)] {
            assert!(a.poll(secs(before)).is_none(), "early at {before}");
            assert!(matches!(
                a.poll(secs(at)),
                Some(Due::Request { dst, request }) if dst == mac(3) && request == req(2)
            ));
            assert!(a.poll(secs(at)).is_none());
        }
        assert!(a.poll(secs(10)).is_none());
        match a.poll(secs(11)) {
            Some(Due::GaveUp { dst, plain }) => {
                assert_eq!(dst, mac(3));
                assert!(plain.is_empty());
            }
            other => panic!("expected give up, got {other:?}"),
        }
        assert_eq!(a.stats().frames_dropped, 1);
        assert!(a.poll(secs(100)).is_none(), "no timer once given up");

        // last request went out at 7
        assert!(matches!(a.send(secs(66), mac(3), 2), Outgoing::Dropped));
        assert!(request_of(a.send(secs(67), mac(3), 3)).is_some());
        assert!(request_of(a.send(secs(68), mac(3), 4)).is_none());
        // a single request, not another round of resends
        assert!(matches!(a.poll(secs(71)), Some(Due::GaveUp { .. })));
        assert!(matches!(a.send(secs(72), mac(3), 5), Outgoing::Dropped));
        assert_eq!(a.stats().frames_dropped, 5);
    }

    /// Under check the waiting frames, and later ones, are sent plain.
    #[test]
    fn check_mode_hands_the_frames_back() {
        let mut a = node(2, Mode::Check, &[3]);
        a.send(secs(0), mac(3), 1);
        for at in [1, 3, 7] {
            assert!(matches!(a.poll(secs(at)), Some(Due::Request { .. })));
        }
        match a.poll(secs(11)) {
            Some(Due::GaveUp { mut plain, .. }) => assert_eq!(plain.pop_front(), Some(1)),
            other => panic!("expected give up, got {other:?}"),
        }
        assert!(matches!(a.send(secs(12), mac(3), 2), Outgoing::Plain(2)));
        assert_eq!(a.stats().frames_dropped, 0);
    }

    /// The queue holds 16; the oldest goes. No certificate, no queue.
    #[test]
    fn the_queue_is_bounded_and_strangers_are_refused() {
        let mut a = node(2, Mode::Strict, &[3]);
        for frame in 0..20 {
            a.send(secs(0), mac(3), frame);
        }
        assert_eq!(a.stats().frames_dropped, 4);
        let mut ready = a.receive(secs(0), mac(3), &ans(3)).ready;
        assert_eq!(ready.len(), MEMBER_QUEUE);
        assert_eq!(ready.pop_front(), Some(4));

        assert!(matches!(a.send(secs(0), mac(9), 1), Outgoing::Dropped));
        let mut c = node(2, Mode::Check, &[]);
        assert!(matches!(c.send(secs(0), mac(9), 1), Outgoing::Plain(1)));
    }

    /// A replayed request is answered once per 10 s at most, and a flood of
    /// them costs one answer per member and then one a minute.
    #[test]
    fn replayed_requests_stay_within_the_answer_budget() {
        let mut a = node(2, Mode::Strict, &[3, 4, 5]);
        let count = |a: &mut Swap, t: u64| {
            [3u8, 4, 5]
                .iter()
                .filter(|&&p| a.receive(secs(t), mac(p), &req(p)).answer.is_some())
                .count()
        };
        let answers =
            |a: &mut Swap, from: u64, to: u64| -> usize { (from..to).map(|t| count(a, t)).sum() };
        // one per member at once
        assert_eq!(count(&mut a, 0), 3);
        assert_eq!(count(&mut a, 0), 0);
        // then one a minute, however hard the flood
        assert_eq!(answers(&mut a, 1, 60), 0);
        assert_eq!(count(&mut a, 60), 1);
        assert_eq!(answers(&mut a, 61, 120), 0);
        assert_eq!(answers(&mut a, 120, 121), 1);
        assert!(a.stats().unanswered > 100);
    }

    /// wf-w7vc: an outsider replaying one member's recorded request every 10 s
    /// cannot keep a rebooted member from being answered. The answer that
    /// comes back next goes to whoever was answered longest ago.
    #[test]
    fn a_replayed_request_does_not_starve_a_rebooted_member() {
        let mut a = node(2, Mode::Strict, &[3, 4]);
        assert!(a.receive(secs(0), mac(3), &req(3)).answer.is_some());
        assert!(a.receive(secs(0), mac(4), &req(4)).answer.is_some());
        let mut answered = None;
        for t in 1..900 {
            // the replay goes first each second
            if t % 10 == 0 {
                a.receive(secs(t), mac(3), &req(3));
            }
            // 4 reboots at 600 s: asks, resends after 1, 2 and 4 s, then once a minute
            let asks = [600, 601, 603, 607].contains(&t) || (t > 611 && (t - 611) % 60 == 0);
            if asks && a.receive(secs(t), mac(4), &req(4)).answer.is_some() {
                answered.get_or_insert(t);
            }
            while let Some(due) = a.poll(secs(t)) {
                if let Due::Answer { dst, answer } = due {
                    assert_eq!(answer, ans(2));
                    if dst == mac(4) {
                        answered.get_or_insert(t);
                    }
                }
            }
        }
        let answered = answered.expect("the rebooted member was never answered");
        assert!(answered <= 661, "answered at {answered} s");
    }

    /// The bound the fix gives: with every tracked member's request recorded
    /// and replayed, each member waits its turn behind all the others, so a
    /// rebooted one is answered within one refill per member (3 here), and no
    /// sooner than that in the worst case.
    #[test]
    fn replaying_every_members_request_delays_each_by_one_refill_per_member() {
        let members = [3, 4, 5];
        let mut a = node(2, Mode::Strict, &members);
        let mut last = [0u64; 3];
        let mut worst = 0;
        let mut answered = |dst: Mac, t: u64| {
            let k = members.iter().position(|s| mac(*s) == dst).unwrap();
            worst = worst.max(t - last[k]);
            last[k] = t;
        };
        for t in 0..1200 {
            if t % 10 == 0 {
                for s in members {
                    if a.receive(secs(t), mac(s), &req(s)).answer.is_some() {
                        answered(mac(s), t);
                    }
                }
            }
            while let Some(due) = a.poll(secs(t)) {
                if let Due::Answer { dst, .. } = due {
                    answered(dst, t);
                }
            }
        }
        let n = members.len() as u64;
        assert!(worst <= n * REFILL.as_secs(), "a member waited {worst} s");
        assert!(worst > (n - 1) * REFILL.as_secs(), "worst wait {worst} s");
    }

    /// A lone member's request the budget held back is answered from `poll` at
    /// the next refill, and a `KeyAns` from it drops the waiting request: it
    /// holds our key, so no answer is due.
    #[test]
    fn a_held_back_request_is_answered_at_the_refill_unless_the_member_answers() {
        let mut a = node(2, Mode::Strict, &[3]);
        assert!(a.receive(secs(0), mac(3), &req(3)).answer.is_some());
        assert!(a.receive(secs(20), mac(3), &req(3)).answer.is_none());
        assert!(a.poll(secs(59)).is_none());
        match a.poll(secs(60)) {
            Some(Due::Answer { dst, answer }) => {
                assert_eq!(dst, mac(3));
                assert_eq!(answer, ans(2));
            }
            other => panic!("expected an answer, got {other:?}"),
        }
        assert!(a.receive(secs(80), mac(3), &req(3)).answer.is_none());
        assert!(a.receive(secs(81), mac(3), &ans(3)).answer.is_none());
        for t in 82..=200 {
            assert!(a.poll(secs(t)).is_none(), "something due at {t} s");
        }
    }

    /// Even with budget to spare, one member is answered once in 10 s.
    #[test]
    fn one_member_is_answered_at_most_every_10_seconds() {
        let mut a = node(2, Mode::Strict, &[3, 4, 5]);
        assert!(a.receive(secs(0), mac(3), &req(3)).answer.is_some());
        assert!(a.receive(secs(9), mac(3), &req(3)).answer.is_none());
        assert!(a.receive(secs(10), mac(3), &req(3)).answer.is_some());
    }

    /// Removing a member drops its key and waiting frames; a member added
    /// again is asked anew.
    #[test]
    fn a_removed_member_loses_its_key() {
        let mut a = node(2, Mode::Strict, &[3, 4]);
        a.receive(secs(0), mac(3), &ans(3));
        a.send(secs(0), mac(4), 1);
        assert!(a.remove_member(mac(3)));
        assert!(a.remove_member(mac(4)));
        assert!(!a.remove_member(mac(4)));
        assert_eq!(a.peer_key(mac(3)), None);
        assert_eq!(a.stats().frames_dropped, 1);
        assert!(a.poll(secs(1)).is_none());
        assert!(matches!(a.send(secs(1), mac(3), 2), Outgoing::Dropped));
        a.upsert_member(&cert(3));
        assert!(request_of(a.send(secs(1), mac(3), 3)).is_some());
    }

    /// Updating a member's certificate keeps its key; a changed key is taken
    /// only if it verifies, and is reported.
    #[test]
    fn a_renewed_certificate_keeps_the_key_and_a_changed_key_is_reported() {
        let mut a = node(2, Mode::Strict, &[3]);
        a.receive(secs(0), mac(3), &ans(3));
        assert!(a.upsert_member(&cert(3)));
        assert_eq!(a.peer_key(mac(3)), Some(own(3).public_key()));

        // a key that member signs, other than the held one
        let k = Keypair::from_seed(&[3; 32]);
        let other = Keypair::from_seed(&[50; 32]).x_pubkey();
        let mut msg = b"wf-wg-key-sig-v1".to_vec();
        msg.extend_from_slice(&MESH.to_be_bytes());
        msg.extend_from_slice(&mac(3).0);
        msg.extend_from_slice(&k.ed_pubkey());
        msg.extend_from_slice(&other);
        let bytes = WgKeyMsg::Req(SignedWgKey {
            wg_pubkey: other,
            signature: k.sign(&msg),
        })
        .encode();
        assert!(a.receive(secs(0), mac(3), &bytes).key_changed);
        assert_eq!(a.peer_key(mac(3)), Some(other));
    }

    /// Under check a member that has encrypted is never sent plain again
    /// (design 70 §7), also once removed, added again and not answering.
    #[test]
    fn check_mode_never_sends_plain_to_a_member_that_has_encrypted() {
        let mut a = node(2, Mode::Check, &[3]);
        a.receive(secs(0), mac(3), &ans(3));
        assert!(a.remove_member(mac(3)));
        assert!(matches!(a.send(secs(1), mac(3), 1), Outgoing::Dropped));

        assert!(a.upsert_member(&cert(3)));
        request_of(a.send(secs(2), mac(3), 2)).unwrap();
        for at in [3, 5, 9] {
            assert!(matches!(a.poll(secs(at)), Some(Due::Request { .. })));
        }
        match a.poll(secs(13)) {
            Some(Due::GaveUp { plain, .. }) => assert!(plain.is_empty()),
            other => panic!("expected give up, got {other:?}"),
        }
        assert!(matches!(a.send(secs(14), mac(3), 3), Outgoing::Dropped));
        assert_eq!(a.stats().frames_dropped, 3);
    }

    /// With no room left to remember who encrypted, nothing is sent plain.
    #[test]
    fn a_full_record_of_encrypting_members_fails_closed() {
        let mut a = node(2, Mode::Check, &[]);
        for seed in [3, 4, 5, 6, 7] {
            assert!(a.upsert_member(&cert(seed)));
            a.receive(secs(0), mac(seed), &ans(seed));
            a.remove_member(mac(seed));
        }
        assert!(matches!(a.send(secs(1), mac(7), 1), Outgoing::Dropped));
        assert!(matches!(a.send(secs(1), mac(9), 2), Outgoing::Dropped));
    }

    /// A forgery never displaces the held key, however many arrive, and a
    /// replay of the held pair is compared, not verified. No limit on
    /// verifications: a member forging another's `src` must not be able to
    /// stop its key being learned (design 70 §7).
    #[test]
    fn forgeries_never_block_a_key_and_a_verified_pair_is_not_verified_again() {
        let mut a = node(2, Mode::Strict, &[3, 4]);
        a.receive(secs(0), mac(3), &ans(3));
        for _ in 0..10 {
            a.receive(secs(5), mac(3), &ans(9));
        }
        assert_eq!(a.stats().unverified, 10);
        assert_eq!(a.peer_key(mac(3)), Some(own(3).public_key()));
        assert!(a.receive(secs(5), mac(3), &req(3)).answer.is_some());

        // a flood of forgeries in one instant does not stop the real key
        for _ in 0..10 {
            a.receive(secs(5), mac(4), &ans(9));
        }
        a.receive(secs(5), mac(4), &ans(4));
        assert_eq!(a.peer_key(mac(4)), Some(own(4).public_key()));
    }

    /// The table holds `N`.
    #[test]
    fn the_table_is_bounded() {
        let mut a = node(2, Mode::Strict, &[3, 4, 5, 6]);
        assert!(!a.upsert_member(&cert(7)));
        assert!(a.upsert_member(&cert(3)), "already tracked");
    }
}
