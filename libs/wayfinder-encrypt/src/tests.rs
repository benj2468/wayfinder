//! Nodes wired back to back: what one writes to the mesh is delivered to the
//! node its destination MAC names, which is all a relay does to it.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::sync::Arc;

use wayfinder_auth::Authority;
use wayfinder_auth::Clocked;
use wayfinder_auth::Keypair;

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
    wire: Vec<Vec<u8>>,
    queue: VecDeque<Vec<u8>>,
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
                let broadcast = frame[0] & 1 == 1 && frame[6..12] != m.0;
                if broadcast || frame[..6] == m.0 {
                    let out = self.nodes[i].from_mesh(self.now, &frame);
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
            .any(|f| f.windows(what.len()).any(|w| w == what))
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
    assert!(
        net.wire
            .iter()
            .all(|f| f[12..14] == SEALED_ETHERTYPE.to_be_bytes())
    );
}

/// A sealed frame is 34 bytes longer than the frame it carries.
#[test]
fn sealing_adds_34_bytes() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    let n = net.wire.len();
    assert_eq!(net.a_to_b(OTHER, &[7; 100]).len(), 1);
    assert_eq!(net.wire[n..].len(), 1);
    assert_eq!(net.wire[n].len(), 14 + 100 + usize::from(OVERHEAD));
}

/// The keys are swapped once, before the first handshake.
#[test]
fn keys_are_swapped_once_before_the_first_handshake() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    net.a_to_b(OTHER, SECRET);
    net.a_to_b(OTHER, SECRET);
    let firsts: Vec<u8> = net.wire.iter().map(|f| f[14]).collect();
    // KeyReq, KeyAns, then WireGuard's initiation (1) and response (2).
    assert_eq!(firsts[..4], [0x10, 0x11, 1, 2]);
    assert_eq!(firsts.iter().filter(|b| **b >= 0x10).count(), 2);
}

/// A WireGuard initiation from B to A with a good `mac1`, made by a pair of
/// throwaway nodes: A's key is the same in every node built from its seed.
fn init_from_b() -> Vec<u8> {
    let mut b = node(B, Mode::Strict, &[A, B]);
    let mut a = node(A, Mode::Strict, &[A, B]);
    let frame = eth(mac(A), mac(B), OTHER, SECRET);
    let req = b.from_host(secs(1), &frame).mesh.remove(0);
    let ans = a.from_mesh(secs(1), &req).mesh.remove(0);
    let init = b.from_mesh(secs(1), &ans).mesh.remove(0);
    assert_eq!(init[14], 1);
    init
}

/// A handshake from a member whose key is not held asks for the key and goes
/// no further.
#[test]
fn a_handshake_without_a_verified_key_never_starts() {
    let mut a = node(A, Mode::Strict, &[A, B]);
    let out = a.from_mesh(secs(1), &init_from_b());
    assert!(out.host.is_empty());
    assert_eq!(out.mesh.len(), 1);
    assert_eq!(out.mesh[0][14], 0x10, "only a KeyReq");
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
    assert_eq!(out.mesh[0][14], 0x10);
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
        assert!(out.mesh.iter().all(|f| f[14] != 3));
    }
    let out = net.nodes[i].from_mesh(secs(1), &init_from_b());
    assert_eq!(out.mesh.len(), 1);
    assert_eq!(out.mesh[0][14], 3, "a cookie reply, not a response");
    assert_eq!(out.mesh[0][..6], mac(B).0);

    // The limiter counts real seconds, whether or not a session exists.
    std::thread::sleep(Duration::from_millis(1100));
    net.nodes[i].sync(&view(A, &[]));
    net.nodes[i].sync(&view(A, &[B]));
    net.nodes[i].tick(secs(3));
    let out = net.nodes[i].from_mesh(secs(3), &init_from_b());
    assert!(out.mesh.iter().all(|f| f[14] != 3));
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
            assert_eq!(f[14], 0x10, "only KeyReqs");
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
        .filter(|f| f[12..14] == OTHER.to_be_bytes())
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

/// A relay can rewrite the plain MACs, which WireGuard does not cover.
#[test]
fn a_sealed_frame_for_another_node_or_from_another_peer_is_dropped() {
    let mut net = Net::new(Mode::Strict, &[A, B, C]);
    net.a_to_b(OTHER, SECRET);
    // Seal without delivering.
    let i = net.at(A);
    let sealed = net.nodes[i]
        .from_host(secs(1), &eth(mac(B), mac(A), OTHER, SECRET))
        .mesh
        .remove(0);

    let mut other_dst = sealed.clone();
    other_dst[..6].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
    net.inject(B, &other_dst);
    assert_eq!(net.stats(B).wrong_dst, 1);

    // C is a member, but this is not C's session.
    let mut other_src = sealed.clone();
    other_src[6..12].copy_from_slice(&mac(C).0);
    net.inject(B, &other_src);
    // Nobody's MAC.
    let mut unknown_src = sealed.clone();
    unknown_src[6..12].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
    net.inject(B, &unknown_src);
    assert!(net.got(B).is_empty());
    assert_eq!(net.stats(B).unopened, 2);

    net.inject(B, &sealed);
    assert_eq!(net.got(B).len(), 1);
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
        .remove(0);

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
        let ans = a.from_mesh(secs(1), &req).mesh.remove(0);
        early.from_mesh(secs(1), &ans).mesh.remove(0)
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
    let ans = net.nodes[i].from_mesh(secs(2), &req).mesh.remove(0);
    let init = restarted.from_mesh(secs(2), &ans).mesh.remove(0);
    assert!(!net.nodes[i].from_mesh(secs(2), &init).mesh.is_empty());

    // The earlier date is refused while the session is remembered.
    assert!(net.nodes[i].from_mesh(secs(3), &old_init).mesh.is_empty());
    net.nodes[i].tick(secs(181));
    assert!(net.nodes[i].from_mesh(secs(181), &old_init).mesh.is_empty());
    net.nodes[i].tick(secs(183));
    let answer = net.nodes[i].from_mesh(secs(183), &old_init).mesh;
    assert_eq!(answer.len(), 1, "answered after the reset");
    assert_eq!(answer[0][14], 2);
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

const RANGE: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 0);

fn address4(seed: u8) -> [u8; 4] {
    computed_ipv4(RANGE, &cert(seed).ed_pubkey).octets()
}

/// A [`Net`] whose nodes all give members computed IPv4 addresses.
fn net4(mode: Mode, seeds: &[u8]) -> Net {
    let mut net = Net::new(mode, seeds);
    // The range is set before the first sync, as the driver does.
    net.nodes = seeds
        .iter()
        .map(|s| {
            let mut e = Encryptor::new(mac(*s), mode, secs(1)).ipv4_range(RANGE);
            e.sync(&view(*s, seeds));
            e
        })
        .collect();
    net
}

#[test]
fn a_computed_ipv4_address_is_the_range_and_22_bits_of_the_key() {
    let a = address4(A);
    assert_eq!((a[0], a[1] & 0xc0), (10, 64));
    assert_ne!(a, address4(B));
    let host = u32::from_be_bytes(a) & 0x003f_ffff;
    assert_eq!(host, wayfinder_auth::computed_ipv4_host(&cert(A).ed_pubkey));
}

/// The host's ARP request for a computed address is answered here, and never
/// goes on the air.
#[test]
fn a_computed_ipv4_address_is_answered_locally() {
    let mut net = net4(Mode::Strict, &[A, B]);
    let ask = |target| eth(BROADCAST, mac(A), ARP, &arp(mac(A), address4(A), target));
    net.send(A, &ask(address4(B)));
    let answer = net.got(A).remove(0);
    assert!(net.wire.is_empty());
    let mut reply = vec![0, 1, 8, 0, 6, 4, 0, 2];
    reply.extend(mac(B).0);
    reply.extend(address4(B));
    reply.extend(mac(A).0);
    reply.extend(address4(A));
    assert_eq!(answer, eth(mac(A), mac(B), ARP, &reply));

    // Nobody's: swallowed, not sent.
    net.send(A, &ask(address4(C)));
    assert!(net.got(A).is_empty() && net.wire.is_empty());

    // A probe for a duplicate of it is not answered.
    let probe = arp(mac(A), [0; 4], address4(B));
    net.send(A, &eth(BROADCAST, mac(A), ARP, &probe));
    assert!(net.got(A).is_empty() && net.wire.is_empty());
}

#[test]
fn a_computed_ipv4_address_cannot_be_taken() {
    let mut net = net4(Mode::Strict, &[A, B, C]);
    // C speaks first, from B's address.
    let packet = ipv4(address4(B), address4(A));
    net.send(C, &eth(mac(A), mac(C), IPV4, &packet));
    let claim = arp(mac(C), address4(B), address4(A));
    // Put on the air directly: a liar does not run its own checks.
    net.inject(A, &eth(BROADCAST, mac(C), ARP, &claim));
    assert!(net.got(A).is_empty());
    assert_eq!(net.stats(A).address_refused, 2);
    // Nor any address of the range that is not its own.
    let stray = ipv4([10, 64, 0, 1], address4(A));
    net.send(C, &eth(mac(A), mac(C), IPV4, &stray));
    assert!(net.got(A).is_empty());
    // B's own is accepted.
    net.send(B, &eth(mac(A), mac(B), IPV4, &packet));
    assert_eq!(net.got(A).len(), 1);
    // And the host cannot be steered into sending it elsewhere.
    let n = net.wire.len();
    let out = ipv4(address4(A), address4(B));
    net.send(A, &eth(mac(C), mac(A), IPV4, &out));
    assert_eq!(net.wire.len(), n);
}

/// With no range set, the addresses in it are ordinary ones.
#[test]
fn without_a_range_ipv4_goes_by_first_claim() {
    let mut net = Net::new(Mode::Strict, &[A, B]);
    let packet = ipv4(address4(B), address4(A));
    net.send(A, &eth(mac(B), mac(A), IPV4, &packet));
    assert_eq!(net.got(B).len(), 1);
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
    ];
    for f in frames {
        for n in 0..=f.len() {
            e.from_mesh(secs(1), &f[..n]);
            e.from_host(secs(1), &f[..n]);
        }
    }
}

/// Two identity seeds whose keys compute the same IPv4 address: about 2,500
/// keys, by the birthday bound on 22 bits.
fn colliding_seeds() -> [[u8; 32]; 2] {
    static PAIR: std::sync::OnceLock<[[u8; 32]; 2]> = std::sync::OnceLock::new();
    *PAIR.get_or_init(|| {
        let seed = |n: u32| {
            let mut s = [0x5a; 32];
            s[..4].copy_from_slice(&n.to_be_bytes());
            s
        };
        let mut seen = std::collections::HashMap::new();
        (0..)
            .find_map(|n| {
                let key = Keypair::from_seed(&seed(n)).ed_pubkey();
                let host = wayfinder_auth::computed_ipv4_host(&key);
                seen.insert(host, n).map(|first| [seed(first), seed(n)])
            })
            .unwrap()
    })
}

/// The certificate of the device, or of the person's session, holding `seed`.
fn cert_of(seed: [u8; 32], user: bool) -> VerifiedCert {
    let authority = authority();
    let k = Keypair::from_seed(&seed);
    let (mac, ed, x) = (k.derived_mac(), k.ed_pubkey(), k.x_pubkey());
    let cert = if user {
        authority.issue_user_cert(mac, ed, x, 0, 1000, false)
    } else {
        authority.issue_cert(mac, ed, x, 0, 1000)
    };
    authority
        .trust_anchor()
        .verify_cert(&cert, Clocked::At(1))
        .unwrap()
}

/// A node holding `seed`, with the computed IPv4 range, in a mesh of `members`.
fn ranged(seed: [u8; 32], members: &[VerifiedCert]) -> Encryptor {
    let own = cert_of(seed, false);
    let mut e = Encryptor::new(own.mac, Mode::Strict, secs(1)).ipv4_range(RANGE);
    e.sync(&MeshView {
        own: Some(OwnIdentity {
            seed,
            mesh: authority().trust_anchor(),
        }),
        members: members.to_vec(),
    });
    e
}

fn shared_address(seed: [u8; 32]) -> [u8; 4] {
    computed_ipv4(RANGE, &cert_of(seed, false).ed_pubkey).octets()
}

/// Whether `e` gives its host a broadcast from `by` sent from `from`.
fn accepts(e: &mut Encryptor, by: &VerifiedCert, from: [u8; 4]) -> bool {
    let frame = eth(BROADCAST, by.mac, IPV4, &ipv4(from, [255; 4]));
    !e.from_mesh(secs(1), &frame).host.is_empty()
}

/// The MAC `e` answers its host's ARP for `target` with.
fn resolves(e: &mut Encryptor, target: [u8; 4]) -> Option<Mac> {
    let own = e.own_mac;
    let frame = eth(BROADCAST, own, ARP, &arp(own, [10, 64, 0, 1], target));
    let out = e.from_host(secs(1), &frame);
    out.host.first().map(|f| Mac(f[6..12].try_into().unwrap()))
}

#[test]
fn a_second_member_with_a_taken_ipv4_address_does_not_get_it() {
    let [one, two] = colliding_seeds();
    let (first, second) = (cert_of(one, false), cert_of(two, false));
    let shared = shared_address(one);
    let mut e = ranged([A; 32], &[first]);
    e.sync(&MeshView {
        own: Some(OwnIdentity {
            seed: [A; 32],
            mesh: authority().trust_anchor(),
        }),
        members: vec![first, second],
    });
    assert!(accepts(&mut e, &first, shared));
    assert!(!accepts(&mut e, &second, shared));
    assert_eq!(resolves(&mut e, shared), Some(first.mac));
}

#[test]
fn two_members_seen_together_with_one_ipv4_address_both_lose_it() {
    let [one, two] = colliding_seeds();
    let (first, second) = (cert_of(one, false), cert_of(two, false));
    let shared = shared_address(one);
    let mut e = ranged([A; 32], &[first, second]);
    assert!(!accepts(&mut e, &first, shared));
    assert!(!accepts(&mut e, &second, shared));
    assert_eq!(resolves(&mut e, shared), None);
}

#[test]
fn a_member_does_not_get_this_nodes_own_ipv4_address() {
    let [one, two] = colliding_seeds();
    let other = cert_of(two, false);
    let mut e = ranged(one, &[other]);
    assert!(!accepts(&mut e, &other, shared_address(one)));
    assert_eq!(resolves(&mut e, shared_address(one)), None);
}

/// A person picks the key they sign in with, so they could pick one that
/// computes a device's address.
#[test]
fn a_session_certificate_has_no_computed_ipv4_address() {
    let [one, two] = colliding_seeds();
    let shared = shared_address(one);
    let session = cert_of(two, true);
    let mut e = ranged([A; 32], &[session]);
    assert!(!accepts(&mut e, &session, shared));
    assert_eq!(resolves(&mut e, shared), None);

    // Nor does it take the address from the device.
    let device = cert_of(one, false);
    let mut e = ranged([A; 32], &[device, session]);
    assert!(accepts(&mut e, &device, shared));
    assert!(!accepts(&mut e, &session, shared));
    assert_eq!(resolves(&mut e, shared), Some(device.mac));
}
