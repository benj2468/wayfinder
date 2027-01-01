//! Nodes wired back to back: what one writes to the mesh is delivered to the
//! node it is addressed to, which is all a relay does to it.

use std::collections::VecDeque;
use std::net::Ipv6Addr;
use std::sync::Arc;

use wayfinder_auth::Authority;
use wayfinder_auth::Clocked;
use wayfinder_auth::Keypair;

use interfaces::frame::SEALED_DATA_PREFIX;

use super::*;

const IPV4: u16 = 0x0800;
const ARP: u16 = 0x0806;
const IPV6: u16 = 0x86DD;
/// Any EtherType that is neither IP nor ARP.
const OTHER: u16 = 0x1234;
const BROADCAST: Mac = Mac([0xff; 6]);
const SECRET: &[u8] = b"secret!!secret!!";

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn authority() -> Authority {
    Authority::from_seed(&[1; 32], 7)
}

fn cert(seed: u8) -> VerifiedCert {
    let authority = authority();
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

fn view(seed: u8, peers: &[u8]) -> MeshView {
    MeshView {
        own: Some(OwnIdentity {
            seed: [seed; 32],
            mesh: authority().trust_anchor(),
        }),
        // A node's own advert can come back to it, so its own cert is listed.
        members: peers.iter().chain([&seed]).map(|p| cert(*p)).collect(),
    }
}

fn node(seed: u8, mode: Mode, peers: &[u8]) -> Encryptor {
    let mut e = Encryptor::new(mac(seed), mode, secs(1));
    e.sync(&view(seed, peers));
    e
}

fn eth(dst: Mac, src: Mac, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = dst.0.to_vec();
    f.extend(src.0);
    f.extend(ethertype.to_be_bytes());
    f.extend(payload);
    f
}

/// Who a frame for the mesh is addressed to: what a BATMAN header would name.
fn to(f: &ToMesh) -> Mac {
    f.to.unwrap_or_else(|| Mac(f.bytes[..6].try_into().unwrap()))
}

/// A frame's message type: WireGuard's 1 to 4, or a key swap's.
fn kind(f: &ToMesh) -> u8 {
    f.bytes[if f.to.is_some() { 2 } else { 14 }]
}

fn ipv4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0];
    p.extend(src);
    p.extend(dst);
    p.extend(SECRET);
    p
}

fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, next: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend((body.len() as u16).to_be_bytes());
    p.extend([next, 255]);
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend(body);
    p
}

fn arp(sha: Mac, spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0, 1, 8, 0, 6, 4, 0, 1];
    p.extend(sha.0);
    p.extend(spa);
    p.extend([0; 6]);
    p.extend(tpa);
    p
}

/// A neighbour solicitation (135) or advertisement (136) for `target`, with
/// `lladdr` in the matching link-layer address option.
fn ndp(kind: u8, target: Ipv6Addr, lladdr: Mac) -> Vec<u8> {
    let mut p = vec![kind, 0, 0, 0, 0, 0, 0, 0];
    p.extend(target.octets());
    p.extend([if kind == 135 { 1 } else { 2 }, 1]);
    p.extend(lladdr.0);
    p
}

fn address(seed: u8) -> Ipv6Addr {
    computed_address(&cert(seed).ed_pubkey)
}

const A: u8 = 2;
const B: u8 = 3;
const C: u8 = 4;

/// Nodes and the mesh between them. `wire` is every frame that crossed it, as
/// a relay sees it; `host` is what each node's TAP was given.
struct Net {
    seeds: Vec<u8>,
    nodes: Vec<Encryptor>,
    host: Vec<Vec<Vec<u8>>>,
    wire: Vec<ToMesh>,
    queue: VecDeque<ToMesh>,
    now: Duration,
}

impl Net {
    fn new(mode: Mode, seeds: &[u8]) -> Self {
        Self {
            seeds: seeds.to_vec(),
            nodes: seeds.iter().map(|s| node(*s, mode, seeds)).collect(),
            host: vec![Vec::new(); seeds.len()],
            wire: Vec::new(),
            queue: VecDeque::new(),
            now: secs(1),
        }
    }

    fn at(&self, seed: u8) -> usize {
        self.seeds.iter().position(|s| *s == seed).unwrap()
    }

    fn take(&mut self, i: usize, out: Out) {
        self.host[i].extend(out.host);
        self.queue.extend(out.mesh);
    }

    fn run(&mut self) {
        let mut steps = 0;
        while let Some(frame) = self.queue.pop_front() {
            steps += 1;
            assert!(steps < 200, "the nodes never went quiet");
            self.wire.push(frame.clone());
            for i in 0..self.nodes.len() {
                let m = mac(self.seeds[i]);
                let group = frame.to.is_none() && frame.bytes[0] & 1 == 1;
                if (group && frame.bytes[6..12] != m.0) || to(&frame) == m {
                    let out = self.nodes[i].from_mesh(self.now, &frame.bytes);
                    self.take(i, out);
                }
            }
        }
    }

    /// The host at `seed` sends `frame`.
    fn send(&mut self, seed: u8, frame: &[u8]) {
        let i = self.at(seed);
        let out = self.nodes[i].from_host(self.now, frame);
        self.take(i, out);
        self.run();
    }

    /// `frame` arrives at `seed` from the mesh, however it was made.
    fn inject(&mut self, seed: u8, frame: &[u8]) {
        let i = self.at(seed);
        let out = self.nodes[i].from_mesh(self.now, frame);
        self.take(i, out);
        self.run();
    }

    fn got(&mut self, seed: u8) -> Vec<Vec<u8>> {
        let i = self.at(seed);
        std::mem::take(&mut self.host[i])
    }

    fn stats(&self, seed: u8) -> Stats {
        self.nodes[self.at(seed)].stats()
    }

    fn sync(&mut self, seed: u8, peers: &[u8]) {
        let i = self.at(seed);
        self.nodes[i].sync(&view(seed, peers));
    }

    fn readable(&self, what: &[u8]) -> bool {
        self.wire
            .iter()
            .any(|f| f.bytes.windows(what.len()).any(|w| w == what))
    }

    fn a_to_b(&mut self, ethertype: u16, payload: &[u8]) -> Vec<Vec<u8>> {
        let frame = eth(mac(B), mac(A), ethertype, payload);
        self.send(A, &frame);
        self.got(B)
    }
}

/// IPv4, IPv6 and a frame that is not IP arrive as they were sent, and nothing
/// on the mesh carries their contents.
#[test]
fn any_protocol_crosses_without_the_relay_reading_it() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    for (ethertype, payload) in [
        (IPV4, ipv4([10, 0, 0, 1], [10, 0, 0, 2])),
        (
            IPV6,
            ipv6(
                "fe80::1".parse().unwrap(),
                "fe80::2".parse().unwrap(),
                17,
                SECRET,
            ),
        ),
        (OTHER, SECRET.to_vec()),
    ] {
        let sent = eth(mac(B), mac(A), ethertype, &payload);
        net.send(A, &sent);
        assert_eq!(net.got(B), [sent], "ethertype {ethertype:#06x}");
    }
    assert!(!net.readable(SECRET));
    // User frames go as data messages, which name neither end.
    for f in &net.wire {
        if kind(f) == 4 {
            assert_eq!(f.to.map(|m| m == mac(A) || m == mac(B)), Some(true));
            assert!(f.bytes.starts_with(&SEALED_DATA_PREFIX));
            for end in [mac(A), mac(B)] {
                assert!(!f.bytes.windows(6).any(|w| w == end.0));
            }
        } else {
            assert_eq!(f.to, None);
            assert_eq!(f.bytes[12..14], SEALED_ETHERTYPE.to_be_bytes());
        }
    }
}

/// A sealed frame is 22 bytes longer than the frame it carries.
#[test]
fn sealing_adds_22_bytes() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    let n = net.wire.len();
    assert_eq!(net.a_to_b(OTHER, &[7; 100]).len(), 1);
    assert_eq!(net.wire[n..].len(), 1);
    assert_eq!(OVERHEAD, 22);
    assert_eq!(net.wire[n].bytes.len(), 14 + 100 + 22);
}

/// The keys are swapped once, before the first handshake.
#[test]
fn keys_are_swapped_once_before_the_first_handshake() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    net.a_to_b(OTHER, SECRET);
    let firsts: Vec<u8> = net.wire.iter().map(kind).collect();
    // KeyReq, KeyAns, then WireGuard's initiation (1) and response (2).
    assert_eq!(firsts[..4], [0x10, 0x11, 1, 2]);
    assert_eq!(firsts.iter().filter(|b| **b >= 0x10).count(), 2);
    // The initiator confirms the session with an empty data message.
    assert!(
        net.wire
            .iter()
            .any(|f| kind(f) == 4 && f.bytes.len() == 2 + 32)
    );
    assert_eq!(net.stats(A).unopened + net.stats(B).unopened, 0);
}

/// A data message is only itself without the MACs: with them it is refused, and
/// so is one whose receiver index is no session's.
#[test]
fn only_a_data_message_of_a_session_is_opened() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    let i = net.at(A);
    let sealed = net.nodes[i]
        .from_host(secs(1), &eth(mac(B), mac(A), OTHER, SECRET))
        .mesh
        .remove(0)
        .bytes;

    net.inject(B, &eth(mac(B), mac(A), SEALED_ETHERTYPE, &sealed[2..]));
    let mut other_index = sealed.clone();
    other_index[6] ^= 1;
    net.inject(B, &other_index);
    for n in SEALED_DATA_PREFIX.len()..10 {
        net.inject(B, &sealed[..n]);
    }
    assert!(net.got(B).is_empty());
    assert_eq!(net.stats(B).unopened, 6);

    net.inject(B, &sealed);
    assert_eq!(net.got(B).len(), 1);
}

/// A WireGuard initiation from B to A with a good `mac1`, made by a pair of
/// throwaway nodes: A's key is the same in every node built from its seed. Also
/// returns the B that made it.
fn init_from_b_and_b() -> (Vec<u8>, Encryptor) {
    let mut b = node(B, Mode::Strict, &[A, B]);
    let mut a = node(A, Mode::Strict, &[A, B]);
    let frame = eth(mac(A), mac(B), OTHER, SECRET);
    let req = b.from_host(secs(1), &frame).mesh.remove(0);
    let ans = a.from_mesh(secs(1), &req.bytes).mesh.remove(0);
    let init = b.from_mesh(secs(1), &ans.bytes).mesh.remove(0);
    assert_eq!(kind(&init), 1);
    (init.bytes, b)
}

fn init_from_b() -> Vec<u8> {
    init_from_b_and_b().0
}

/// A handshake from a member whose key is not held asks for the key and goes
/// no further.
#[test]
fn a_handshake_without_a_verified_key_never_starts() {
    let mut a = node(A, Mode::Strict, &[A, B]);
    let out = a.from_mesh(secs(1), &init_from_b());
    assert!(out.host.is_empty());
    assert_eq!(out.mesh.len(), 1);
    assert_eq!(kind(&out.mesh[0]), 0x10, "only a KeyReq");
}

/// Anyone can write a member's MAC on a frame. WireGuard's `mac1` is checked
/// before anything is spent on an initiation.
#[test]
fn an_initiation_with_a_bad_mac1_is_ignored() {
    let mut a = node(A, Mode::Strict, &[A, B]);
    let mut forged = init_from_b();
    forged[14 + 20] ^= 1;
    for _ in 0..50 {
        let out = a.from_mesh(secs(1), &forged);
        assert!(out.mesh.is_empty() && out.host.is_empty());
    }
    assert_eq!(a.stats().unopened, 50);
    // It used none of the member's allowance, and left no session behind.
    let out = a.from_mesh(secs(1), &init_from_b());
    assert_eq!(out.mesh.len(), 1);
    assert_eq!(kind(&out.mesh[0]), 0x10);
}

/// Past the allowance for one source, an initiation earns a cookie reply and
/// no key exchange, until the second is over.
#[test]
fn a_flood_of_initiations_earns_cookie_replies() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    let i = net.at(A);
    let init = init_from_b();
    // B's response to A's own handshake, just now, used one.
    for _ in 1..HANDSHAKE_LIMIT {
        let out = net.nodes[i].from_mesh(secs(1), &init);
        assert!(out.mesh.iter().all(|f| kind(f) != 3));
    }
    let (init, mut b) = init_from_b_and_b();
    let out = net.nodes[i].from_mesh(secs(1), &init);
    assert_eq!(out.mesh.len(), 1);
    assert_eq!(kind(&out.mesh[0]), 3, "a cookie reply, not a response");
    assert_eq!(to(&out.mesh[0]), mac(B));
    b.from_mesh(secs(1), &out.mesh[0].bytes);
    assert_eq!(b.stats().unopened, 0, "the initiator takes the cookie");

    // The limiter counts real seconds, whether or not a session exists.
    std::thread::sleep(Duration::from_millis(1100));
    net.nodes[i].sync(&view(A, &[]));
    net.nodes[i].sync(&view(A, &[B]));
    net.nodes[i].tick(secs(3));
    let out = net.nodes[i].from_mesh(secs(3), &init_from_b());
    assert!(out.mesh.iter().all(|f| kind(f) != 3));
}

#[test]
fn strict_refuses_plain_unicast_from_the_mesh() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    for ethertype in [IPV4, IPV6, OTHER, ARP] {
        net.inject(B, &eth(mac(B), mac(A), ethertype, &[0; 60]));
    }
    // Also for a machine behind this node's port.
    net.inject(B, &eth(Mac([2, 9, 9, 9, 9, 9]), mac(A), OTHER, &[0; 60]));
    assert!(net.got(B).is_empty());
    assert_eq!(net.stats(B).plain_refused, 5);
}

#[test]
fn nothing_leaves_plain_in_strict() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    // No member owns this MAC; and a machine bridged behind A's port.
    net.send(A, &eth(Mac([2, 9, 9, 9, 9, 9]), mac(A), OTHER, SECRET));
    net.send(A, &eth(mac(B), Mac([2, 9, 9, 9, 9, 9]), OTHER, SECRET));
    assert!(net.wire.is_empty());
    assert_eq!(net.stats(A).unsent, 2);

    // A member that never answers: the request is resent, then given up.
    let i = net.at(A);
    let before = net.nodes[i].swap_frames_dropped();
    let out = net.nodes[i].from_host(secs(1), &eth(mac(B), mac(A), OTHER, SECRET));
    assert_eq!(out.mesh.len(), 1);
    for t in 2..20 {
        for f in net.nodes[i].tick(secs(t)).mesh {
            assert_eq!(kind(&f), 0x10, "only KeyReqs");
        }
    }
    assert_eq!(net.nodes[i].swap_frames_dropped(), before + 1);
}

/// With no identity there is nothing to seal with, and nothing goes plain.
#[test]
fn a_node_in_no_mesh_sends_and_accepts_no_unicast() {
    for mode in [Mode::Strict, Mode::Check] {
        let mut e = Encryptor::new(mac(A), mode, secs(1));
        e.sync(&MeshView::default());
        let out = e.from_host(secs(1), &eth(mac(B), mac(A), OTHER, SECRET));
        assert!(out.mesh.is_empty() && out.host.is_empty());
    }
}

#[test]
fn check_sends_plain_to_a_member_that_does_not_answer() {
    let mut net = Net::new(Mode::Check, &[A, B]);
    let i = net.at(A);
    let frame = eth(mac(B), mac(A), OTHER, SECRET);
    net.nodes[i].from_host(secs(1), &frame);
    let sent: Vec<_> = (2..20)
        .flat_map(|t| net.nodes[i].tick(secs(t)).mesh)
        .filter(|f| f.bytes[12..14] == OTHER.to_be_bytes())
        .map(|f| f.bytes)
        .collect();
    assert_eq!(sent, [frame]);
    assert_eq!(net.stats(A).plain_out, 1);
    // And accepts plain from it, counted.
    net.inject(A, &eth(mac(A), mac(B), OTHER, SECRET));
    assert_eq!(net.got(A).len(), 1);
    assert_eq!(net.stats(A).plain_in, 1);
}

/// The receiver would take it for a sealed frame.
#[test]
fn a_plain_frame_of_the_sealed_type_is_dropped() {
    let mut net = Net::new(Mode::Check, &[A, B]);
    net.send(
        A,
        &eth(Mac([2, 9, 9, 9, 9, 9]), mac(A), SEALED_ETHERTYPE, SECRET),
    );
    assert!(net.wire.is_empty());
    assert_eq!(net.stats(A).unsent, 1);
}

/// Design 70 §3.2: a host frame of the sealed type never leaves plain, to a
/// group address either.
#[test]
fn a_group_frame_of_the_sealed_type_is_dropped() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.send(A, &eth(BROADCAST, mac(A), SEALED_ETHERTYPE, SECRET));
    assert!(net.wire.is_empty());
    assert_eq!(net.stats(A).unsent, 1);
}

#[test]
fn broadcast_passes_unchanged() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    let frame = eth(BROADCAST, mac(A), OTHER, SECRET);
    net.send(A, &frame);
    assert_eq!(net.got(B), [frame]);
}

/// A data message opens only at the node whose session it belongs to.
#[test]
fn a_sealed_frame_delivered_to_another_member_does_not_open() {
    let mut net = Net::new(Mode::Strict, &[A, B, C]);
    net.a_to_b(OTHER, SECRET);
    // C has a session with A too, so it is a session that refuses.
    net.send(A, &eth(mac(C), mac(A), OTHER, SECRET));
    assert_eq!(net.got(C).len(), 1);
    // Seal without delivering.
    let i = net.at(A);
    let sealed = net.nodes[i]
        .from_host(secs(1), &eth(mac(B), mac(A), OTHER, SECRET))
        .mesh
        .remove(0)
        .bytes;

    net.inject(C, &sealed);
    assert!(net.got(C).is_empty());
    assert_eq!(net.stats(C).unopened, 1);

    // A handshake message still names its destination.
    let mut init = init_from_b();
    init[..6].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
    net.inject(A, &init);
    assert_eq!(net.stats(A).wrong_dst, 1);

    net.inject(B, &sealed);
    assert_eq!(net.got(B).len(), 1);
}

/// A session remembers indices its tunnel has freed, so two can list one:
/// the message still opens, under whichever it belongs to.
#[test]
fn an_index_two_sessions_list_still_opens() {
    // The peers are tried in a random order: repeat until both have led.
    for _ in 0..32 {
        let mut net = Net::new(Mode::Strict, &[A, B, C]);
        net.a_to_b(OTHER, SECRET);
        net.send(C, &eth(mac(B), mac(C), OTHER, SECRET));
        net.got(B);
        let (a, b) = (net.at(A), net.at(B));
        let sealed = net.nodes[a]
            .from_host(secs(1), &eth(mac(B), mac(A), OTHER, SECRET))
            .mesh
            .remove(0)
            .bytes;
        let index = receiver_index(&sealed[2..]).unwrap();
        let peers = &mut net.nodes[b].joined.as_mut().unwrap().peers;
        let other = peers.get_mut(&mac(C)).unwrap().session.as_mut().unwrap();
        other.indices.push_back(index);

        net.inject(B, &sealed);
        assert_eq!(net.got(B).len(), 1);
        assert_eq!(net.stats(B).unopened, 0);
    }
}

/// Ethernet pads a payload shorter than 46 bytes, and the router passes the
/// padding on. Behind the 9-byte unicast header, a keepalive (34 bytes) and
/// the shortest data message (36) are padded; both must still open.
#[test]
fn a_padded_short_message_still_opens() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    let a = net.at(A);
    let j = net.nodes[a].joined.as_mut().unwrap();
    let session = j.peers.get_mut(&mac(B)).unwrap().session.as_mut().unwrap();
    let keepalive = session
        .tunn
        .handle_outgoing_packet(Packet::from_bytes(BytesMut::new()), || 0)
        .unwrap();
    let mut keepalive = wg_message(mac(B), mac(A), keepalive, &mut session.indices).bytes;
    assert_eq!(keepalive.len(), 34);
    keepalive.resize(46 - 9, 0);
    net.inject(B, &keepalive);
    assert_eq!(net.stats(B).unopened, 0);

    let mut shortest = net.nodes[a]
        .from_host(secs(1), &eth(mac(B), mac(A), OTHER, &[]))
        .mesh
        .remove(0)
        .bytes;
    assert_eq!(shortest.len(), 36);
    // Whatever the NIC pads with.
    shortest.push(0xA5);
    net.inject(B, &shortest);
    assert_eq!(net.got(B), vec![eth(mac(B), mac(A), OTHER, &[])]);
    assert_eq!(net.stats(B).unopened, 0);
}

/// A revoked member leaves the view, and its session goes with it.
#[test]
fn revoking_a_member_ends_its_session() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    let i = net.at(B);
    let late = net.nodes[i]
        .from_host(secs(1), &eth(mac(A), mac(B), OTHER, SECRET))
        .mesh
        .remove(0)
        .bytes;

    net.sync(A, &[]);
    net.inject(A, &late);
    assert!(net.got(A).is_empty());
    let n = net.wire.len();
    net.send(A, &eth(mac(B), mac(A), OTHER, SECRET));
    assert_eq!(net.wire.len(), n, "nothing is sent to it");
}

/// WireGuard refuses a handshake dated before the newest it accepted from a
/// peer. A session silent for 180 s is reset, which forgets that date.
#[test]
fn a_member_whose_clock_went_back_recovers() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    // B makes a handshake that A does not see yet: an earlier date.
    let old_init = {
        let mut early = node(B, Mode::Strict, &[A, B]);
        let frame = eth(mac(A), mac(B), OTHER, SECRET);
        let mut a = node(A, Mode::Strict, &[A, B]);
        let req = early.from_host(secs(1), &frame).mesh.remove(0);
        let ans = a.from_mesh(secs(1), &req.bytes).mesh.remove(0);
        early.from_mesh(secs(1), &ans.bytes).mesh.remove(0).bytes
    };
    assert_eq!(old_init[14], 1);
    // B's later handshake, which A accepts.
    net.a_to_b(OTHER, SECRET);
    net.send(B, &eth(mac(A), mac(B), OTHER, SECRET));
    net.got(A);
    let later = eth(mac(A), mac(B), OTHER, b"later");
    let mut restarted = node(B, Mode::Strict, &[A, B]);
    let req = restarted.from_host(secs(2), &later).mesh.remove(0);
    let i = net.at(A);
    let ans = net.nodes[i].from_mesh(secs(2), &req.bytes).mesh.remove(0);
    let init = restarted
        .from_mesh(secs(2), &ans.bytes)
        .mesh
        .remove(0)
        .bytes;
    assert!(!net.nodes[i].from_mesh(secs(2), &init).mesh.is_empty());

    // The earlier date is refused while the session is remembered.
    assert!(net.nodes[i].from_mesh(secs(3), &old_init).mesh.is_empty());
    net.nodes[i].tick(secs(181));
    assert!(net.nodes[i].from_mesh(secs(181), &old_init).mesh.is_empty());
    net.nodes[i].tick(secs(183));
    let answer = net.nodes[i].from_mesh(secs(183), &old_init).mesh;
    assert_eq!(answer.len(), 1, "answered after the reset");
    assert_eq!(kind(&answer[0]), 2);
}

fn alarms_of(f: impl FnOnce()) -> usize {
    let board = Arc::new(wayfinder_alarm::SharedBoard::new());
    wayfinder_alarm::with_board(&board, f);
    board.snapshot().alarms.len()
}

const X: [u8; 4] = [10, 9, 0, 7];

fn claim(net: &mut Net, by: u8, to: u8) -> Vec<Vec<u8>> {
    let frame = eth(BROADCAST, mac(by), ARP, &arp(mac(by), X, [10, 9, 0, 1]));
    net.send(by, &frame);
    net.got(to)
}

fn packet_from(net: &mut Net, by: u8, to: u8) -> Vec<Vec<u8>> {
    let frame = eth(mac(to), mac(by), IPV4, &ipv4(X, [10, 9, 0, 1]));
    net.send(by, &frame);
    net.got(to)
}

/// An address belongs to the first member that claimed it: another's claim is
/// refused with an alarm, and so are packets it sends from it.
#[test]
fn the_first_claim_holds() {
    let mut net = Net::new(Mode::Strict, &[A, B, C]);
    assert_eq!(claim(&mut net, B, A).len(), 1);
    assert_eq!(alarms_of(|| assert!(claim(&mut net, C, A).is_empty())), 1);
    assert!(packet_from(&mut net, C, A).is_empty());
    assert_eq!(net.stats(A).address_refused, 2);
    assert_eq!(packet_from(&mut net, B, A).len(), 1);
    // In an NDP advertisement too, whatever extension headers precede it.
    let x: Ipv6Addr = "fd00::7".parse().unwrap();
    let all: Ipv6Addr = "ff02::1".parse().unwrap();
    let mcast = Mac([0x33, 0x33, 0, 0, 0, 1]);
    let na = |by| {
        eth(
            mcast,
            mac(by),
            IPV6,
            &ipv6(x, all, 58, &ndp(136, x, mac(by))),
        )
    };
    net.send(B, &na(B));
    assert_eq!(net.got(A).len(), 1);
    net.send(C, &na(C));
    assert!(net.got(A).is_empty());
    let mut body = vec![58, 0, 1, 4, 0, 0, 0, 0];
    body.extend(ndp(136, x, mac(C)));
    let link_local = "fe80::c".parse().unwrap();
    net.send(
        C,
        &eth(mcast, mac(C), IPV6, &ipv6(link_local, all, 0, &body)),
    );
    assert!(net.got(A).is_empty());
}

/// A claim names the MAC that will be used: it must be the sender's.
#[test]
fn a_claim_for_another_mac_is_refused() {
    let mut net = Net::new(Mode::Strict, &[A, B, C]);
    net.send(
        C,
        &eth(BROADCAST, mac(C), ARP, &arp(mac(B), X, [10, 9, 0, 1])),
    );
    assert!(net.got(A).is_empty());
    // A priority tag does not hide it: Linux reads the frame inside.
    let mut tagged = vec![0, 0];
    tagged.extend(ARP.to_be_bytes());
    tagged.extend(arp(mac(B), X, [10, 9, 0, 1]));
    net.send(C, &eth(BROADCAST, mac(C), 0x8100, &tagged));
    assert!(net.got(A).is_empty());
}

/// No member takes an address this node's own host uses.
#[test]
fn this_hosts_address_cannot_be_claimed() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    assert_eq!(claim(&mut net, A, B).len(), 1);
    assert!(claim(&mut net, B, A).is_empty());
}

#[test]
fn a_claim_ends_with_its_member_or_after_ten_idle_minutes() {
    let mut net = Net::new(Mode::Strict, &[A, B, C]);
    claim(&mut net, B, A);
    // Traffic from the address keeps it.
    net.now = secs(500);
    assert_eq!(packet_from(&mut net, B, A).len(), 1);
    net.now = secs(1099);
    assert!(claim(&mut net, C, A).is_empty());
    net.now = secs(1101);
    assert_eq!(claim(&mut net, C, A).len(), 1);
    // Revoked, or its adverts timed out: free at once.
    net.sync(A, &[B]);
    assert_eq!(claim(&mut net, B, A).len(), 1);
}

#[test]
fn a_member_holds_at_most_eight_addresses() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    let mut accepted = 0;
    let alarms = alarms_of(|| {
        for last in 1..=9 {
            let payload = arp(mac(B), [10, 9, 1, last], [10, 9, 0, 1]);
            net.send(B, &eth(BROADCAST, mac(B), ARP, &payload));
            accepted += net.got(A).len();
        }
    });
    assert_eq!((accepted, alarms), (8, 1));
}

/// The host's lookup for a computed address is answered here, and never goes
/// on the air.
#[test]
fn a_computed_address_is_answered_locally() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    let asker: Ipv6Addr = address(A);
    let solicited = Mac([0x33, 0x33, 0xff, 1, 2, 3]);
    let ns = |target| {
        let dst = "ff02::1:ff01:203".parse().unwrap();
        eth(
            solicited,
            mac(A),
            IPV6,
            &ipv6(asker, dst, 58, &ndp(135, target, mac(A))),
        )
    };
    net.send(A, &ns(address(B)));
    let answer = net.got(A).remove(0);
    assert!(net.wire.is_empty());
    assert_eq!(answer[..12], eth(mac(A), mac(B), IPV6, &[])[..12]);
    let icmp = &answer[14 + 40..];
    assert_eq!(icmp[0], 136);
    assert_eq!(icmp[8..24], address(B).octets());
    assert_eq!(icmp[26..32], mac(B).0);
    assert_eq!(icmpv6_sum(&answer[14..]), 0xffff, "checksum");

    // Nobody's: swallowed, not sent.
    net.send(A, &ns(address(C)));
    assert!(net.got(A).is_empty() && net.wire.is_empty());
}

fn icmpv6_sum(packet: &[u8]) -> u32 {
    let body = &packet[40..];
    let mut sum = body.len() as u32 + 58;
    for w in packet[8..40].chunks(2).chain(body.chunks(2)) {
        sum += u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

#[test]
fn a_computed_address_cannot_be_taken() {
    let mut net = Net::new(Mode::Strict, &[A, B, C]);
    // C speaks first, from B's address and as its holder.
    let packet = ipv6(address(B), address(A), 17, SECRET);
    net.send(C, &eth(mac(A), mac(C), IPV6, &packet));
    let all = "ff02::1".parse().unwrap();
    let na = ipv6(address(C), all, 58, &ndp(136, address(B), mac(C)));
    net.send(C, &eth(Mac([0x33, 0x33, 0, 0, 0, 1]), mac(C), IPV6, &na));
    assert!(net.got(A).is_empty());
    assert_eq!(net.stats(A).address_refused, 2);
    // B's own is accepted.
    net.send(B, &eth(mac(A), mac(B), IPV6, &packet));
    assert_eq!(net.got(A).len(), 1);
    // And the host cannot be steered into sending it elsewhere.
    let n = net.wire.len();
    let out = ipv6(address(A), address(B), 17, SECRET);
    net.send(A, &eth(mac(C), mac(A), IPV6, &out));
    assert_eq!(net.wire.len(), n);
}

#[test]
fn computed_addresses_share_one_private_prefix() {
    let a = address(A);
    assert_eq!(a.segments()[..3], [0xfd21, 0xa70d, 0x469e]);
    assert_ne!(a, address(B));
}

/// Whatever arrives, cut short anywhere, nothing panics.
#[test]
fn truncated_frames_are_harmless() {
    let mut e = node(A, Mode::Check, &[A, B]);
    let frames = [
        eth(mac(A), mac(B), ARP, &arp(mac(B), X, X)),
        eth(mac(A), mac(B), IPV4, &ipv4(X, X)),
        eth(
            mac(A),
            mac(B),
            IPV6,
            &ipv6(address(B), address(A), 58, &ndp(136, address(B), mac(B))),
        ),
        eth(mac(A), mac(B), SEALED_ETHERTYPE, &[1, 0, 0, 0, 5]),
        eth(mac(A), mac(B), SEALED_ETHERTYPE, &[4, 0, 0, 0, 5]),
        [&SEALED_DATA_PREFIX[..], &[5; 40]].concat(),
    ];
    for f in frames {
        for n in 0..=f.len() {
            e.from_mesh(secs(1), &f[..n]);
            e.from_host(secs(1), &f[..n]);
        }
    }
}
