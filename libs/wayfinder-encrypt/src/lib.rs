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
use std::net::IpAddr;
use std::net::Ipv4Addr;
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
use wayfinder_alarm::AlarmKind;
use wayfinder_alarm::NodeId;
use wayfinder_alarm::Severity;
use wayfinder_alarm::Subject;
use wayfinder_auth::KeySwap;
use wayfinder_auth::Keypair;
use wayfinder_auth::OwnWgKey;
use wayfinder_auth::TrustAnchor;
use wayfinder_auth::VerifiedCert;
use wayfinder_auth::computed_ipv4_host;
use wayfinder_auth::wg_swap::Due;
use wayfinder_auth::wg_swap::Handshake;
pub use wayfinder_auth::wg_swap::Mode;
use wayfinder_auth::wg_swap::Outgoing;
use x25519_dalek::PublicKey;
use x25519_dalek::StaticSecret;

use crate::claims::Claims;

pub use addr::IPV4_PREFIX_LEN;
pub use addr::PREFIX_LEN;
pub use addr::computed_address;
pub use addr::computed_ipv4;
pub use addr::computed_range_start;

/// EtherType of a sealed frame and of the key swap: IEEE's second local
/// experimental number. A constant, so that two nodes cannot disagree.
pub const SEALED_ETHERTYPE: u16 = 0x88B6;

/// What sealing adds to a frame: WireGuard's 32 bytes and the EtherType that
/// moved inside. The interface's MTU drops by this.
pub const OVERHEAD: u16 = 34;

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

/// This node's end of every session.
struct Device {
    secret: StaticSecret,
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
}

impl Session {
    fn new(own: &Device, key: [u8; 32]) -> Self {
        Self {
            tunn: Tunn::new(
                own.secret.clone(),
                PublicKey::from(key),
                None,
                None,
                IndexTable::from_os_rng(),
                own.limiter.clone(),
            ),
            key,
            handshake_at: None,
        }
    }
}

struct Peer {
    ed_pubkey: [u8; 32],
    address: Ipv6Addr,
    /// The computed IPv4 address bits this member's key asks for; `None` for
    /// a person's session, which holds no such address.
    ipv4_bits: Option<u32>,
    /// The computed IPv4 address, if this member alone holds it.
    ipv4: Option<Ipv4Addr>,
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

/// A sealed frame or key message for `dst`.
fn sealed(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
    let mut f = header(dst, src, SEALED_ETHERTYPE);
    f.extend(payload);
    f
}

fn wg_bytes(packet: WgKind) -> BytesMut {
    BytesMut::from(&Packet::from(packet)[..])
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
    if let Some(p) = peer
        .session(device, key)
        .tunn
        .handle_outgoing_packet(inner, || len)
    {
        out.mesh.push(sealed(dst, own, &wg_bytes(p)));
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

    /// Give each member the IPv4 address computed from its key, in the /10 that
    /// starts at `range`. Call before the first [`Self::sync`].
    pub fn ipv4_range(mut self, range: Ipv4Addr) -> Self {
        self.claims.range = Some(range);
        self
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
        let range = self.claims.range;
        let own_bits =
            range.map(|_| computed_ipv4_host(&Keypair::from_seed(&j.identity.seed).ed_pubkey()));
        // Members first seen now: none of them was there before another.
        let mut fresh = Vec::new();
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
            // A person picks the key they sign in with, so could pick one that
            // computes a device's address.
            let ipv4_bits = (!cert.user).then(|| computed_ipv4_host(&cert.ed_pubkey));
            let mut ipv4 = range
                .filter(|_| !cert.user)
                .and_then(|r| addr::member_ipv4(r, &cert.ed_pubkey));
            if ipv4.is_some() {
                // The authority refuses this, so it takes a certificate signed
                // some other way. Whoever had the address keeps it; of two
                // seen together neither does.
                let mut taken = ipv4_bits == own_bits;
                for (other, p) in &mut j.peers {
                    if *other != mac && p.ipv4_bits == ipv4_bits {
                        taken = true;
                        if fresh.contains(other) {
                            p.ipv4 = None;
                        }
                    }
                }
                if taken {
                    tracing::warn!(?mac, "computed IPv4 address already held: not given");
                    ipv4 = None;
                }
            }
            fresh.push(mac);
            j.peers.insert(
                mac,
                Peer {
                    ed_pubkey: cert.ed_pubkey,
                    address: computed_address(&cert.ed_pubkey),
                    ipv4_bits,
                    ipv4,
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
        out.mesh.push(frame);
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
        if let Some(range) = self.claims.range
            && let Some((target, asker)) = claims::arp_request(ethertype, payload)
            && addr::in_ipv4_range(range, target)
        {
            let owner = self.joined.as_ref().and_then(|j| {
                j.peers
                    .iter()
                    .find(|(_, p)| p.ipv4 == Some(target))
                    .map(|(mac, _)| *mac)
            });
            // An unspecified asker is probing for a duplicate, not asking.
            if let Some(mac) = owner
                && !asker.is_unspecified()
            {
                let mut answer = header(src, mac, ethertype);
                answer.extend(claims::arp_reply(target, asker, mac, src));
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
            out.mesh.push(frame.to_vec());
            return out;
        }
        let Some(j) = &mut self.joined else {
            self.stats.unsent += 1;
            return out;
        };
        // A computed address is only ever its owner's.
        let to: Option<IpAddr> = match ethertype {
            0x86DD => payload
                .get(24..40)
                .and_then(|a| <[u8; 16]>::try_from(a).ok())
                .map(Into::into),
            0x0800 => payload
                .get(16..20)
                .and_then(|a| <[u8; 4]>::try_from(a).ok())
                .map(Into::into),
            _ => None,
        };
        if let Some(to) = to
            && self.claims.reserved(to)
            && !j.peers.get(&dst).is_some_and(|p| match to {
                IpAddr::V6(to) => p.address == to,
                IpAddr::V4(to) => p.ipv4 == Some(to),
            })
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
                out.mesh.extend(request.map(|r| sealed(dst, src, &r)));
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
            .map(|p| (p.address, p.ipv4));
        let admitted = parse(&frame)
            .and_then(|(_, _, ethertype, payload)| claims::asserted(src, ethertype, payload))
            .is_some_and(|a| self.claims.admit(now, src, computed, &a));
        if admitted {
            out.host.push(frame);
        } else {
            refuse_address(&mut self.stats, src);
        }
    }

    /// A frame the router delivered to this node.
    pub fn from_mesh(&mut self, now: Duration, frame: &[u8]) -> Out {
        let mut out = Out::default();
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
        // WireGuard does not cover the MACs, which cross every relay.
        if dst != self.own_mac {
            self.stats.wrong_dst += 1;
            tracing::trace!(?src, ?dst, "drop: sealed frame for another node");
            return out;
        }
        match self.open(now, src, payload, &mut out) {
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
            out.mesh.extend(got.answer.map(|a| sealed(src, own, &a)));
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
                out.mesh.push(sealed(src, own, &wg_bytes(cookie)));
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
                    out.mesh.extend(request.map(|r| sealed(src, own, &r)));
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
                out.mesh.push(sealed(src, own, &wg_bytes(reply)));
                // No padding here either.
                for p in session.tunn.get_queued_packets(|| 0) {
                    out.mesh.push(sealed(src, own, &wg_bytes(p)));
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
                out.mesh.push(sealed(*mac, own, &wg_bytes(p)));
            }
        }
        let mut plain = Vec::new();
        while let Some(due) = j.swap.poll(now) {
            match due {
                Due::Request { dst, request } => out.mesh.push(sealed(dst, own, &request)),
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
