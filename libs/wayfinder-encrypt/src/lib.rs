//! End-to-end encryption of unicast on the mesh's one interface (design 70
//! §3.2 and §3.6).
//!
//! [`Encryptor`] stands between the host's TAP and the mesh. It seals each
//! unicast frame for the member that owns its destination MAC, opens what
//! members seal for this node, runs the key swap, and keeps track of which
//! member each IP address belongs to.
//!
//! It does no I/O. Every call takes `now`, a monotonic time since any fixed
//! instant, and returns the frames to write. The key swap, address claims and
//! the 180 s session reset follow `now`. WireGuard's own timers, its handshake
//! timestamps and the handshake limiter's one-second window are
//! `gotatun-noise`'s, which reads the real clock.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod addr;
mod claims;

use std::collections::HashMap;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use gotatun_noise::Tunn;
use gotatun_noise::TunnResult;
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_packet::Packet;
use gotatun_packet::WgKind;
use interfaces::frame::Mac;
use interfaces::frame::SEALED_DATA_PREFIX;
use wayfinder_alarm::AlarmKind;
use wayfinder_alarm::NodeId;
use wayfinder_alarm::Severity;
use wayfinder_alarm::Subject;
use wayfinder_auth::KeySwap;
use wayfinder_auth::Keypair;
use wayfinder_auth::OwnWgKey;
use wayfinder_auth::TrustAnchor;
use wayfinder_auth::VerifiedCert;
use wayfinder_auth::wg_swap::Due;
use wayfinder_auth::wg_swap::Handshake;
pub use wayfinder_auth::wg_swap::Mode;
use wayfinder_auth::wg_swap::Outgoing;
use x25519_dalek::PublicKey;
use x25519_dalek::StaticSecret;

use crate::claims::Claims;

pub use addr::PREFIX_LEN;
pub use addr::computed_address;

/// EtherType of a sealed frame and of the key swap: IEEE's second local
/// experimental number. A constant, so that two nodes cannot disagree.
pub const SEALED_ETHERTYPE: u16 = 0x88B6;

/// What sealing adds to a frame: WireGuard's 32 bytes, the EtherType that
/// moved inside and the one that marks it sealed, less the two MACs, which are
/// not sent. The interface's MTU drops by this.
pub const OVERHEAD: u16 = 22;

/// The most receiver indices kept for a session. Every handshake message made
/// takes a new one, about 18 while an unanswered handshake is retried, and the
/// session in use must not be pushed out by them.
const INDICES: usize = 32;

/// The most members sealed for at once (design 70 §6).
// shortcut: a host's router knows up to 1024 members, and those past this many
// get no session (dropped under strict). Raise it with the mesh.
pub const MAX_MEMBERS: usize = 128;

/// A session with no new handshake for this long is reset (`REJECT_AFTER_TIME`).
/// WireGuard refuses a handshake dated before the newest it accepted from a
/// peer, so this is what lets one whose clock went back return.
const SESSION_LIFETIME: Duration = Duration::from_secs(180);

/// Initiations and responses one source MAC may send in a second before it
/// has to echo a cookie. A member retries every 5 s.
const HANDSHAKE_LIMIT: u64 = 10;

const ETH: usize = 14;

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

/// One frame for the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToMesh {
    /// `Some` for a sealed data message: the member to unicast `bytes` to.
    /// `None` when `bytes` is a whole Ethernet frame, which names its own.
    pub to: Option<Mac>,
    /// The frame or payload.
    pub bytes: Vec<u8>,
}

impl ToMesh {
    /// A whole Ethernet frame.
    fn frame(bytes: Vec<u8>) -> Self {
        Self { to: None, bytes }
    }
}

/// Frames to write.
#[derive(Debug, Default)]
pub struct Out {
    /// For the router, as if the host had sent them.
    pub mesh: Vec<ToMesh>,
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

/// This node's end of every session.
struct Device {
    secret: StaticSecret,
    /// Shared by every session, so that no two hold one index at once.
    indices: IndexTable,
    /// WireGuard's handshake defences (`mac1`, cookies).
    limiter: Arc<RateLimiter>,
}

/// A WireGuard session with one member.
struct Session {
    tunn: Tunn,
    /// The member's WireGuard key the session is with.
    key: [u8; 32],
    /// When the last handshake message was accepted.
    handshake_at: Option<Duration>,
    /// The indices this node gave in its handshake messages. A data message
    /// names one of them, which is all that says who sent it.
    indices: VecDeque<u32>,
}

impl Session {
    fn new(own: &Device, key: [u8; 32]) -> Self {
        Self {
            tunn: Tunn::new(
                own.secret.clone(),
                PublicKey::from(key),
                None,
                None,
                own.indices.clone(),
                own.limiter.clone(),
            ),
            key,
            handshake_at: None,
            indices: VecDeque::new(),
        }
    }
}

struct Peer {
    ed_pubkey: [u8; 32],
    address: Ipv6Addr,
    session: Option<Session>,
}

impl Peer {
    /// The session under `key`, starting one if there is none.
    fn session(&mut self, own: &Device, key: [u8; 32]) -> &mut Session {
        if self.session.as_ref().is_some_and(|s| s.key != key) {
            self.session = None;
        }
        self.session.get_or_insert_with(|| Session::new(own, key))
    }
}

/// What exists only while the node is in a mesh.
struct Joined {
    identity: OwnIdentity,
    device: Device,
    swap: Box<KeySwap<Vec<u8>, MAX_MEMBERS>>,
    peers: HashMap<Mac, Peer>,
}

/// The encryption state of one node.
pub struct Encryptor {
    own_mac: Mac,
    mode: Mode,
    answer_refill: Duration,
    joined: Option<Joined>,
    claims: Claims,
    stats: Stats,
}

fn header(dst: Mac, src: Mac, ethertype: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(ETH);
    f.extend(dst.0);
    f.extend(src.0);
    f.extend(ethertype.to_be_bytes());
    f
}

/// A handshake, cookie or key message for `dst`, behind its Ethernet header:
/// no session says yet who sent it.
fn sealed(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
    let mut f = header(dst, src, SEALED_ETHERTYPE);
    f.extend(payload);
    f
}

fn wg_bytes(packet: WgKind) -> BytesMut {
    BytesMut::from(&Packet::from(packet)[..])
}

/// WireGuard's message `packet` for `dst`. A data message goes without MACs:
/// the mesh header names `dst`, and its receiver index names the sender.
fn wg_message(dst: Mac, own: Mac, packet: WgKind, indices: &mut VecDeque<u32>) -> ToMesh {
    let data = matches!(packet, WgKind::Data(_));
    // A handshake's `sender_idx` is what the peer's data will name.
    let index = matches!(packet, WgKind::HandshakeInit(_) | WgKind::HandshakeResp(_));
    let bytes = wg_bytes(packet);
    if data {
        let mut payload = SEALED_ETHERTYPE.to_be_bytes().to_vec();
        payload.extend_from_slice(&bytes);
        return ToMesh {
            to: Some(dst),
            bytes: payload,
        };
    }
    if index && let Some(i) = receiver_index(&bytes) {
        if indices.len() == INDICES {
            indices.pop_front();
        }
        indices.push_back(i);
    }
    ToMesh::frame(sealed(dst, own, &bytes))
}

/// A keepalive: WireGuard's 16-byte data header and 16-byte tag, no payload.
const KEEPALIVE_LEN: usize = 32;

/// The longest data message Ethernet can have padded: the 46-byte minimum
/// payload less the 9-byte unicast header, the shortest a router puts in front
/// of it, and the sealed EtherType before the message.
const PADDED_MAX: usize = 46 - 9 - size_of::<u16>();

/// The index at offset 4 of a WireGuard message: `sender_idx` of a handshake,
/// `receiver_idx` of a data message.
fn receiver_index(message: &[u8]) -> Option<u32> {
    let (index, _) = message.get(4..)?.split_first_chunk::<4>()?;
    Some(u32::from_le_bytes(*index))
}

/// Seal `frame`, a whole Ethernet frame for `dst`, under its session.
fn seal(
    peer: &mut Peer,
    device: &Device,
    key: [u8; 32],
    dst: Mac,
    own: Mac,
    frame: &[u8],
    out: &mut Out,
) {
    // The EtherType travels inside, so any protocol is carried and none shows.
    let inner = Packet::from_bytes(BytesMut::from(&frame[12..]));
    // An MTU of the packet's own length: no padding, for airtime.
    let len = u16::try_from(inner.len()).unwrap_or(u16::MAX);
    let session = peer.session(device, key);
    if let Some(p) = session.tunn.handle_outgoing_packet(inner, || len) {
        out.mesh.push(wg_message(dst, own, p, &mut session.indices));
    }
}

/// Raise the alarm for a frame refused over an address in it.
fn refuse_address(stats: &mut Stats, src: Mac) {
    stats.address_refused += 1;
    tracing::trace!(?src, "drop: the address belongs to another member");
    wayfinder_alarm::alarm!(
        Severity::Warning,
        AlarmKind::IdentityConflict,
        Subject::Node(NodeId::new(&src.0)),
        "claimed an address that is not its to claim"
    );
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
            joined: None,
            claims: Claims::default(),
            stats: Stats::default(),
        }
    }

    /// Follow the mesh: call at least once a second.
    ///
    /// A member missing from `view`, revoked or timed out, loses its session,
    /// its key and its addresses.
    pub fn sync(&mut self, view: &MeshView) {
        let identity = view
            .own
            .as_ref()
            .filter(|o| Keypair::from_seed(&o.seed).derived_mac() == self.own_mac);
        if self.joined.as_ref().map(|j| &j.identity) != identity {
            self.claims.clear();
            self.joined = identity.map(|identity| {
                let key = OwnWgKey::new(&identity.seed, identity.mesh.mesh_id);
                let secret = StaticSecret::from(key.secret_bytes());
                let limiter = RateLimiter::new(&PublicKey::from(&secret), HANDSHAKE_LIMIT);
                Joined {
                    identity: identity.clone(),
                    device: Device {
                        secret,
                        indices: IndexTable::from_os_rng(),
                        limiter: Arc::new(limiter),
                    },
                    swap: Box::new(KeySwap::new(key, self.mode, self.answer_refill)),
                    peers: HashMap::new(),
                }
            });
            tracing::info!(
                joined = self.joined.is_some(),
                "encryption identity changed"
            );
        }
        let Some(j) = &mut self.joined else {
            return;
        };

        let members: HashMap<Mac, &VerifiedCert> = view
            .members
            .iter()
            .filter(|c| c.mac != self.own_mac)
            .map(|c| (c.mac, c))
            .collect();
        // Removals first, so that a full table has room for the newcomers.
        j.peers.retain(|mac, _| {
            let keep = members.contains_key(mac);
            if !keep {
                j.swap.remove_member(*mac);
                self.claims.release(*mac);
                tracing::info!(?mac, "no longer a member: session ended");
            }
            keep
        });
        for (mac, cert) in members {
            if j.peers
                .get(&mac)
                .is_some_and(|p| p.ed_pubkey == cert.ed_pubkey)
            {
                continue;
            }
            if !j.swap.upsert_member(cert) {
                tracing::debug!(?mac, "no room for another member");
                continue;
            }
            j.peers.insert(
                mac,
                Peer {
                    ed_pubkey: cert.ed_pubkey,
                    address: computed_address(&cert.ed_pubkey),
                    session: None,
                },
            );
        }
    }

    /// Send `frame` unsealed, which only [`Mode::Check`] asks for.
    fn plain(&mut self, frame: Vec<u8>, out: &mut Out) {
        // The receiver would take it for a sealed one.
        if frame[12..ETH] == SEALED_ETHERTYPE.to_be_bytes() {
            self.stats.unsent += 1;
            return;
        }
        self.stats.plain_out += 1;
        out.mesh.push(ToMesh::frame(frame));
    }

    /// A frame the host sent.
    pub fn from_host(&mut self, now: Duration, frame: &[u8]) -> Out {
        let mut out = Out::default();
        let Some((dst, src, ethertype, payload)) = parse(frame) else {
            return out;
        };

        // The host's lookup for a computed address is answered here, so that it
        // costs no airtime and no member can answer for another.
        if let Some((target, asker)) = claims::computed_lookup(ethertype, payload) {
            let owner = self.joined.as_ref().and_then(|j| {
                j.peers
                    .iter()
                    .find(|(_, p)| p.address == target)
                    .map(|(mac, _)| *mac)
            });
            if let Some(mac) = owner
                && !asker.is_unspecified()
            {
                let mut answer = header(src, mac, ethertype);
                answer.extend(claims::advertisement(target, asker, mac));
                out.host.push(answer);
            }
            return out;
        }
        if src == self.own_mac
            && let Some(a) = claims::asserted(src, ethertype, payload)
        {
            self.claims.own(now, src, &a);
        }
        // Broadcast and multicast are for the hop-by-hop half (wf-b7rd).
        if is_group(dst) {
            // The receiver would take it for a sealed one (§3.2).
            if ethertype == SEALED_ETHERTYPE {
                self.stats.unsent += 1;
                return out;
            }
            out.mesh.push(ToMesh::frame(frame.to_vec()));
            return out;
        }
        let Some(j) = &mut self.joined else {
            self.stats.unsent += 1;
            return out;
        };
        // A computed address is only ever its owner's.
        if ethertype == 0x86DD
            && let Some(to) = payload.get(24..40)
            && let Ok(to) = <[u8; 16]>::try_from(to)
            && addr::is_computed(to.into())
            && j.peers.get(&dst).map(|p| p.address) != Some(to.into())
        {
            self.stats.unsent += 1;
            return out;
        }
        // From a machine bridged behind this node: the far end would refuse it,
        // since it is not from its session's peer (wf-cl1m).
        if src != self.own_mac {
            match self.mode {
                Mode::Check => self.plain(frame.to_vec(), &mut out),
                Mode::Strict => self.stats.unsent += 1,
            }
            return out;
        }
        match j.swap.send(now, dst, frame.to_vec()) {
            Outgoing::Seal { peer_key, frame } => {
                if let Some(peer) = j.peers.get_mut(&dst) {
                    seal(peer, &j.device, peer_key, dst, src, &frame, &mut out);
                }
            }
            Outgoing::Queued { request } => {
                out.mesh
                    .extend(request.map(|r| ToMesh::frame(sealed(dst, src, &r))));
            }
            Outgoing::Plain(frame) => self.plain(frame, &mut out),
            Outgoing::Dropped => self.stats.unsent += 1,
        }
        out
    }

    /// Deliver a frame from `src` to the host if the addresses in it are its to
    /// use.
    fn deliver(&mut self, now: Duration, src: Mac, frame: Vec<u8>, out: &mut Out) {
        let computed = self
            .joined
            .as_ref()
            .and_then(|j| j.peers.get(&src))
            .map(|p| p.address);
        let admitted = parse(&frame)
            .and_then(|(_, _, ethertype, payload)| claims::asserted(src, ethertype, payload))
            .is_some_and(|a| self.claims.admit(now, src, computed, &a));
        if admitted {
            out.host.push(frame);
        } else {
            refuse_address(&mut self.stats, src);
        }
    }

    /// A sealed data message: the session it opens under says who sent it.
    fn open_data(&mut self, now: Duration, message: &[u8], out: &mut Out) {
        // A session also lists indices its tunnel has freed, which another may
        // since have taken: try every one that lists this one.
        let senders: Vec<Mac> = match (&self.joined, receiver_index(message)) {
            (Some(j), Some(index)) => j
                .peers
                .iter()
                .filter(|(_, p)| {
                    p.session
                        .as_ref()
                        .is_some_and(|s| s.indices.contains(&index))
                })
                .map(|(mac, _)| *mac)
                .collect(),
            _ => Vec::new(),
        };
        // Ethernet pads a short frame and nothing says by how much, so a
        // message short enough to have been padded is also tried shorter. A
        // failed open changes no session, and this is at most four tries.
        let shortest = if message.len() <= PADDED_MAX {
            KEEPALIVE_LEN
        } else {
            message.len()
        };
        for len in (shortest..=message.len()).rev() {
            for src in &senders {
                match self.open(now, *src, &message[..len], out) {
                    Ok(Some(inner)) => return self.deliver(now, *src, inner, out),
                    Ok(None) => return,
                    Err(()) => {}
                }
            }
        }
        self.stats.unopened += 1;
        tracing::trace!("drop: data message did not open");
    }

    /// What the router delivered to this node: a sealed data message, or an
    /// Ethernet frame.
    pub fn from_mesh(&mut self, now: Duration, frame: &[u8]) -> Out {
        let mut out = Out::default();
        if frame.starts_with(&SEALED_DATA_PREFIX) {
            if let Some(message) = frame.get(2..) {
                self.open_data(now, message, &mut out);
            }
            return out;
        }
        let Some((dst, src, ethertype, payload)) = parse(frame) else {
            return out;
        };
        if ethertype != SEALED_ETHERTYPE {
            if is_group(dst) {
                self.deliver(now, src, frame.to_vec(), &mut out);
            } else if self.mode == Mode::Check && self.joined.is_some() {
                self.stats.plain_in += 1;
                self.deliver(now, src, frame.to_vec(), &mut out);
            } else {
                self.stats.plain_refused += 1;
                tracing::trace!(?src, "drop: plain unicast from the mesh");
            }
            return out;
        }
        // Nothing covers the MACs of a handshake, which cross every relay.
        if dst != self.own_mac {
            self.stats.wrong_dst += 1;
            tracing::trace!(?src, ?dst, "drop: sealed frame for another node");
            return out;
        }
        // A data message has no MACs: one that does is not ours.
        let opened = match payload {
            [4, ..] => Err(()),
            _ => self.open(now, src, payload, &mut out),
        };
        match opened {
            Ok(Some(inner)) => self.deliver(now, src, inner, &mut out),
            Ok(None) => {}
            Err(()) => {
                self.stats.unopened += 1;
                tracing::trace!(?src, "drop: did not open");
            }
        }
        out
    }

    /// Handle the payload of a sealed frame from `src`: the frame it carried,
    /// if it carried one.
    fn open(
        &mut self,
        now: Duration,
        src: Mac,
        payload: &[u8],
        out: &mut Out,
    ) -> Result<Option<Vec<u8>>, ()> {
        let own = self.own_mac;
        let j = self.joined.as_mut().ok_or(())?;
        let peer = j.peers.get_mut(&src).ok_or(())?;

        // WireGuard's messages start with a type of 1 to 4.
        if let [0x10 | 0x11, 0, 0, 0, ..] = payload {
            let mut got = j.swap.receive(now, src, payload);
            if got.key_changed {
                peer.session = None;
            }
            out.mesh
                .extend(got.answer.map(|a| ToMesh::frame(sealed(src, own, &a))));
            while let Some(frame) = got.ready.pop_front() {
                if let Some(key) = j.swap.peer_key(src) {
                    seal(peer, &j.device, key, src, own, &frame, out);
                }
            }
            return Ok(None);
        }

        // Before any key exchange or session is spent on a handshake: its
        // `mac1`, and past the limit a cookie. The limiter wants an address;
        // the source MAC stands in for one.
        let mut ip = [0; 16];
        ip[10..].copy_from_slice(&src.0);
        let from = SocketAddr::new(IpAddr::from(ip), 0);
        let message = match j
            .device
            .limiter
            .verify_packet(from, Packet::from_bytes(BytesMut::from(payload)))
        {
            Ok(message) => message,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                out.mesh
                    .push(ToMesh::frame(sealed(src, own, &wg_bytes(cookie))));
                return Ok(None);
            }
            Err(_) => return Err(()),
        };
        if peer.session.is_none() {
            if !matches!(message, WgKind::HandshakeInit(_)) {
                return Err(());
            }
            match j.swap.handshake_from(now, src) {
                Handshake::Proceed { peer_key } => {
                    peer.session(&j.device, peer_key);
                }
                Handshake::Drop { request } => {
                    out.mesh
                        .extend(request.map(|r| ToMesh::frame(sealed(src, own, &r))));
                    return Ok(None);
                }
            }
        }
        let session = peer.session.as_mut().ok_or(())?;
        match session.tunn.handle_incoming_packet(message) {
            TunnResult::Done => Ok(None),
            TunnResult::Err(e) => {
                tracing::trace!(?src, ?e, "wireguard refused a message");
                Err(())
            }
            // Only the handshake is answered, so one was accepted.
            TunnResult::WriteToNetwork(reply) => {
                session.handshake_at = Some(now);
                out.mesh
                    .push(wg_message(src, own, reply, &mut session.indices));
                // No padding here either.
                for p in session.tunn.get_queued_packets(|| 0) {
                    out.mesh.push(wg_message(src, own, p, &mut session.indices));
                }
                Ok(None)
            }
            // A keepalive.
            TunnResult::WriteToTunnel(p) if p.is_empty() => Ok(None),
            TunnResult::WriteToTunnel(p) if p.len() < 2 => Err(()),
            TunnResult::WriteToTunnel(p) => {
                let mut frame = own.0.to_vec();
                frame.extend(src.0);
                frame.extend(&p[..]);
                Ok(Some(frame))
            }
        }
    }

    /// Run the timers: call a few times a second.
    pub fn tick(&mut self, now: Duration) -> Out {
        let mut out = Out::default();
        self.claims.expire(now);
        let own = self.own_mac;
        let Some(j) = &mut self.joined else {
            return out;
        };
        // Clears the per-source counts once a second, on the real clock.
        j.device.limiter.try_reset_count();
        for (mac, peer) in &mut j.peers {
            let Some(session) = &mut peer.session else {
                continue;
            };
            if session
                .handshake_at
                .is_some_and(|at| now.saturating_sub(at) > SESSION_LIFETIME)
            {
                peer.session = None;
                continue;
            }
            // An error means the session ran out, which the next frame renews.
            if let Ok(Some(p)) = session.tunn.update_timers() {
                out.mesh
                    .push(wg_message(*mac, own, p, &mut session.indices));
            }
        }
        let mut plain = Vec::new();
        while let Some(due) = j.swap.poll(now) {
            match due {
                Due::Request { dst, request } => {
                    out.mesh.push(ToMesh::frame(sealed(dst, own, &request)));
                }
                Due::GaveUp {
                    plain: mut frames, ..
                } => {
                    while let Some(f) = frames.pop_front() {
                        plain.push(f);
                    }
                }
            }
        }
        for frame in plain {
            self.plain(frame, &mut out);
        }
        out
    }

    /// What was sent plain or refused so far.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// User frames the key swap dropped: a full queue, no answer under
    /// [`Mode::Strict`], or their member removed.
    pub fn swap_frames_dropped(&self) -> u64 {
        self.joined
            .as_ref()
            .map_or(0, |j| j.swap.stats().frames_dropped)
    }
}

/// An Ethernet frame's destination, source, EtherType and payload.
fn parse(frame: &[u8]) -> Option<(Mac, Mac, u16, &[u8])> {
    let (dst, rest) = frame.split_first_chunk::<6>()?;
    let (src, rest) = rest.split_first_chunk::<6>()?;
    let (ethertype, payload) = rest.split_first_chunk::<2>()?;
    Some((
        Mac(*dst),
        Mac(*src),
        u16::from_be_bytes(*ethertype),
        payload,
    ))
}

fn is_group(mac: Mac) -> bool {
    mac.0[0] & 1 == 1
}

#[cfg(test)]
mod tests;
