//! Design 73 step 1: a relay says in its `RouteVia` record's status whether the
//! route it offers is in good order (2), given up by some node (`0x80` and the
//! low seven bits of that node's address), or neither (1, an older relay).
//!
//! Each test drives real engines that hand each other real adverts of number
//! 11, as §10 asks. The loop tests are the five rings found in review: none may
//! close.

use core::time::Duration;

use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::EMIT_TTL;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::ETH_P_BATMAN;
use crate::wire::stamp_route_via;

/// The destination every test routes toward.
const DEST: u8 = 9;
/// Status 1: the route's state is not said.
const UNSAID: u8 = 1;
/// Status 2: the route is in good order.
const IN_ORDER: u8 = 2;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

/// The mark node `n` writes on a route it gives up.
fn mark(n: u8) -> u8 {
    0x80 | (n & 0x7f)
}

/// An advert of `DEST`'s number `seqno`, as a relay passes it on, with `status`
/// in its `RouteVia` record.
fn offer(seqno: u32, tq: u8, ttl: u8, status: u8) -> Vec<u8> {
    let mut tail = [0u8; 32];
    let len = stamp_route_via(&[], &mut tail, mac(200), status).unwrap();
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq,
        tvlv_len: (len as u16).to_be(),
    };
    [ogm.as_bytes(), &tail[..len]].concat()
}

/// An engine for node `n` that requires proof, with every neighbour the tests
/// use proven but itself. It holds eight proofs, so the list is kept to eight.
fn node(n: u8, now: Duration) -> BatmanEngine<8> {
    let mut e = BatmanEngine::new(mac(n));
    e.set_require_proof(true);
    let peers: &[u8] = match n {
        100 => &[2, 5, 40, 50, 120, 201],
        50 => &[2, 30, 40, 100, 202],
        _ => &[2, 3, 5, 30, 40, 50, 100, 110],
    };
    for &j in peers.iter().filter(|&&j| j != n) {
        e.note_proven(now, mac(j), 0);
    }
    e
}

/// Hand `e` the advert `body` from `via`; returns the re-flood it sends, once
/// the router's hold is over, if any.
fn hear(e: &mut BatmanEngine<8>, now: Duration, via: u8, body: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(mac(0xff).as_bytes());
    bytes.extend_from_slice(mac(via).as_bytes());
    bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    bytes.extend_from_slice(body);
    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
    let mut buf = [0u8; 256];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    e.handle_rx(now, frame, None, &mut reply, &mut ());
    if reply.protocol != ETH_P_BATMAN {
        return None;
    }
    let held = reply.payload[..body.len()].to_vec();
    let mut out = [0u8; 256];
    let len = e.refresh_reflood(now, &held, &mut out)?;
    e.note_reflooded(now, &out[..len]);
    Some(out[..len].to_vec())
}

/// The status in an advert's `RouteVia` record, walking its tail.
fn status_of(advert: &[u8]) -> u8 {
    let mut at = core::mem::size_of::<BatmanOgmPacket>();
    while let Some(&[kind, version, hi, lo]) = advert.get(at..at + 4) {
        if kind == 0x84 {
            return version;
        }
        at += 4 + usize::from(u16::from_be_bytes([hi, lo]));
    }
    panic!("no RouteVia record");
}

fn tq_of(advert: &[u8]) -> u8 {
    BatmanOgmPacket::ref_from_prefix(advert).unwrap().0.tq
}

/// `e`, having used neighbour 2 for number 10, now refuses it.
fn refusing_2(n: u8, now: Duration) -> BatmanEngine<8> {
    let mut e = node(n, now);
    hear(&mut e, now, 2, &offer(10, 200, EMIT_TTL - 1, IN_ORDER));
    e.note_refused(now, mac(2), true);
    e
}

const LATER: Duration = Duration::from_secs(101);
const NOW: Duration = Duration::from_secs(100);

// ── who writes it (§3.2) ──

/// A relay whose next hop is refused marks the route it passes on with its
/// own bits.
#[test]
fn a_node_marks_the_route_it_gives_up() {
    let mut e = refusing_2(5, NOW);
    let out = hear(&mut e, LATER, 2, &offer(11, 200, EMIT_TTL - 1, IN_ORDER)).unwrap();
    assert_eq!((status_of(&out), tq_of(&out)), (mark(5), 0));
}

/// A route that came in good order, of this very number, through a next hop
/// that is fine, goes out in good order.
#[test]
fn a_route_in_good_order_goes_out_in_good_order() {
    let mut e = node(5, NOW);
    let out = hear(&mut e, NOW, 2, &offer(10, 200, EMIT_TTL - 1, IN_ORDER)).unwrap();
    assert_eq!(status_of(&out), IN_ORDER);
}

/// A failing next hop (design 71) is not refused, so it causes no mark.
#[test]
fn a_failing_next_hop_causes_no_mark() {
    let mut e = node(5, NOW);
    hear(&mut e, NOW, 2, &offer(10, 200, EMIT_TTL - 1, IN_ORDER));
    e.note_failing(NOW, mac(DEST), mac(2), true);
    let out = hear(&mut e, LATER, 2, &offer(11, 200, EMIT_TTL - 1, IN_ORDER)).unwrap();
    assert_eq!(status_of(&out), IN_ORDER);
}

/// A relay whose own next hop is good passes a mark on as it came, at TQ 0.
#[test]
fn a_mark_survives_a_relay_whose_own_next_hop_is_good() {
    let mut e = node(5, NOW);
    let out = hear(&mut e, NOW, 2, &offer(10, 0, 40, mark(7))).unwrap();
    assert_eq!((status_of(&out), tq_of(&out)), (mark(7), 0));
}

/// A mark means TQ 0, whatever TQ came with it.
#[test]
fn a_mark_with_a_tq_reads_as_tq_0() {
    let mut e = node(5, NOW);
    let out = hear(&mut e, NOW, 2, &offer(10, 200, 40, mark(7))).unwrap();
    assert_eq!((status_of(&out), tq_of(&out)), (mark(7), 0));
}

/// An older relay says nothing, so a path that came through one says
/// nothing either (rule 1): it may have dropped a mark.
#[test]
fn a_path_that_says_nothing_at_tq_0_goes_out_saying_nothing() {
    let mut e = node(5, NOW);
    let out = hear(&mut e, NOW, 2, &offer(10, 0, 40, UNSAID)).unwrap();
    assert_eq!(status_of(&out), UNSAID);
}

// ── who reads it (§3.3) ──

/// The bug: a TQ 0 path of 16 hops is a real route, and in good order it
/// beats a neighbour that was caught swallowing data.
#[test]
fn a_poor_path_in_good_order_beats_a_refused_next_hop() {
    let mut e = refusing_2(1, NOW);
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 16, IN_ORDER));
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(3)));
}

/// A node that refuses nothing still reads the status once a path to that
/// destination is marked: a short route a higher node gave up does not beat a
/// long one in good order. `red_team.py`'s `attack_wormhole_beside_a_medium_path`,
/// seed 0: `r15` heard `field`'s mark, refused nobody, read `r14`'s 16-hop path
/// by the guess, and so followed `field` back into the tunnel for half the run.
#[test]
fn a_mark_elsewhere_makes_a_node_that_refuses_nothing_read_the_status() {
    let mut e = node(5, NOW);
    hear(&mut e, NOW, 40, &offer(11, 0, EMIT_TTL - 2, mark(40)));
    hear(&mut e, NOW, 3, &offer(11, 0, EMIT_TTL - 16, IN_ORDER));
    assert_eq!(e.next_hop(NOW, mac(DEST)), Some(mac(3)));
}

/// The same path that says nothing is still read by the guess, as an older
/// relay's is today.
#[test]
fn a_poor_path_that_says_nothing_does_not_beat_a_refused_next_hop() {
    let mut e = refusing_2(1, NOW);
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 16, UNSAID));
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

/// A route given up by a node with lower bits ranks before a refused
/// neighbour; one given up by a node with equal or higher bits does not.
#[test]
fn a_refused_next_hop_yields_only_to_a_lower_mark() {
    for (by, moves) in [(0x30, true), (0x50, false), (0x70, false)] {
        let mut e = refusing_2(0x50, NOW);
        hear(&mut e, LATER, 2, &offer(11, 200, EMIT_TTL - 1, IN_ORDER));
        hear(&mut e, LATER, 3, &offer(11, 0, 40, mark(by)));
        let want = if moves { mac(3) } else { mac(2) };
        assert_eq!(e.next_hop(LATER, mac(DEST)), Some(want), "mark {by:#x}");
    }
}

/// The same before this node has passed the number on, where no bound holds
/// it and only the rank decides. Copies at TTL 1 are never re-flooded.
#[test]
fn before_a_reflood_a_refused_next_hop_yields_only_to_a_lower_mark() {
    for (by, moves) in [(0x30, true), (0x50, false), (0x70, false)] {
        let mut e = node(0x50, NOW);
        assert_eq!(hear(&mut e, NOW, 2, &offer(10, 200, 1, IN_ORDER)), None);
        e.note_refused(NOW, mac(2), true);
        assert_eq!(hear(&mut e, NOW, 3, &offer(10, 0, 1, mark(by))), None);
        let want = if moves { mac(3) } else { mac(2) };
        assert_eq!(e.next_hop(NOW, mac(DEST)), Some(want), "mark {by:#x}");
    }
}

/// Of three nodes that refuse one relay and hear each other's marks, only the
/// lowest keeps the relay; the others follow it, and no ring closes.
#[test]
fn of_three_nodes_that_refuse_one_relay_only_the_lowest_keeps_it() {
    let [mut a, mut b, mut c] = [30, 40, 50].map(|n| refusing_2(n, NOW));
    let outs: Vec<Vec<u8>> = [&mut a, &mut b, &mut c]
        .into_iter()
        .map(|e| hear(e, LATER, 2, &offer(11, 200, EMIT_TTL - 1, IN_ORDER)).unwrap())
        .collect();
    let ids = [30, 40, 50];
    for (mine, e) in [&mut a, &mut b, &mut c].into_iter().enumerate() {
        for (from, out) in outs.iter().enumerate() {
            if from != mine {
                hear(e, LATER, ids[from], out);
            }
        }
    }
    assert_eq!(a.next_hop(LATER, mac(DEST)), Some(mac(2)));
    assert_ne!(b.next_hop(LATER, mac(DEST)), Some(mac(2)));
    assert_ne!(c.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

// ── the loops found in review (§10), none of which may close ──

/// Whether the hops `e` and `f` use toward `DEST` point at each other.
fn ring(e: &BatmanEngine<8>, en: u8, f: &BatmanEngine<8>, fn_: u8) -> bool {
    e.next_hop(LATER, mac(DEST)) == Some(mac(fn_)) && f.next_hop(LATER, mac(DEST)) == Some(mac(en))
}

/// 1. Compare with the mark sent. 100 and 50 refuse relay 2. 5 offers 100 a
///    way marked 5, and 100 passes that on. 50 has sent its own mark and hears
///    100's; 100 then hears 50's and must not take it.
#[test]
fn loop_1_a_node_compares_with_the_mark_it_sent() {
    let mut a = refusing_2(100, NOW);
    let mut b = refusing_2(50, NOW);
    let from_b = hear(&mut b, LATER, 2, &offer(11, 200, 49, IN_ORDER)).unwrap();
    let from_a = hear(&mut a, LATER, 5, &offer(11, 0, 44, mark(5))).unwrap();
    assert_eq!(status_of(&from_a), mark(5));
    hear(&mut b, LATER, 100, &from_a);
    hear(&mut a, LATER, 50, &from_b);
    assert_ne!(a.next_hop(LATER, mac(DEST)), Some(mac(50)));
    assert!(!ring(&a, 100, &b, 50));
}

/// 2. Not below the hop's mark. 120 refuses its hop and sends mark 120. 100
///    refuses 120, has nothing else, and must send 120's mark, not its own.
///    110 refuses its hop and hears 100; 120 hears 110. No 120 → 110 → 100 →
///    120.
#[test]
fn loop_2_a_node_never_marks_below_its_hop() {
    let mut top = refusing_2(120, NOW);
    let from_top = hear(&mut top, LATER, 2, &offer(11, 200, 49, IN_ORDER)).unwrap();
    assert_eq!(status_of(&from_top), mark(120));

    let mut mid = node(100, NOW);
    hear(&mut mid, NOW, 120, &offer(10, 200, 48, IN_ORDER));
    mid.note_refused(NOW, mac(120), true);
    let from_mid = hear(&mut mid, LATER, 120, &from_top).unwrap();
    assert_eq!(status_of(&from_mid), mark(120));

    let mut other = refusing_2(110, NOW);
    hear(&mut other, LATER, 100, &from_mid);
    let from_other = hear(&mut other, LATER, 2, &offer(11, 200, 49, IN_ORDER));
    if let Some(out) = from_other {
        hear(&mut top, LATER, 110, &out);
    }
    let hops = [
        top.next_hop(LATER, mac(DEST)),
        other.next_hop(LATER, mac(DEST)),
        mid.next_hop(LATER, mac(DEST)),
    ];
    assert_ne!(hops, [Some(mac(110)), Some(mac(100)), Some(mac(120))]);
}

/// 3. An old relay removes the mark. 100 sends its mark; 30, an old relay,
///    follows it and says nothing; 40 follows 30, refuses it, and must say
///    nothing too (rule 1). 100 hears 40 and must not take it.
#[test]
fn loop_3_an_old_relay_hides_a_mark_from_the_node_that_sent_it() {
    let mut a = refusing_2(100, NOW);
    let from_a = hear(&mut a, LATER, 2, &offer(11, 200, 49, IN_ORDER)).unwrap();
    assert_eq!(status_of(&from_a), mark(100));
    // What an old relay sends on following it: the TQ and TTL, status 1.
    let from_old = offer(11, 0, 47, UNSAID);
    // 40 has refused 30 as well, so it would mark the route with its own,
    // lower, bits, which 100 would follow: 100 → 40 → 30 → 100.
    let mut b = node(40, NOW);
    hear(&mut b, NOW, 30, &offer(10, 0, 47, UNSAID));
    b.note_refused(NOW, mac(30), true);
    let from_b = hear(&mut b, LATER, 30, &from_old).unwrap();
    assert_eq!(status_of(&from_b), UNSAID);
    hear(&mut a, LATER, 40, &from_b);
    assert_eq!(a.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

/// 4. An older number. Every TQ is 0. 30 routes through 100 and misses its
///    marked advert of 11; it hears 11 from another neighbour and must pass it
///    on saying nothing, through `refresh_reflood` too. 40 repeats it, and 100
///    must not take it.
#[test]
fn loop_4_a_path_that_brought_an_older_number_says_nothing() {
    let mut a = node(100, NOW);
    hear(&mut a, NOW, 2, &offer(10, 0, 21, IN_ORDER));
    a.note_refused(NOW, mac(2), true);
    let from_a = hear(&mut a, LATER, 2, &offer(11, 0, 21, IN_ORDER)).unwrap();
    assert_eq!(status_of(&from_a), mark(100));

    // Paths past 25 hops, so that TTL and not the guess orders them.
    let mut relay = node(30, NOW);
    hear(&mut relay, NOW, 100, &offer(10, 0, 20, IN_ORDER));
    // 100's mark is lost; 11 comes by a poorer way, while 100 is still in use.
    let from_relay = hear(&mut relay, LATER, 5, &offer(11, 0, 15, IN_ORDER)).unwrap();
    assert_eq!(relay.next_hop(LATER, mac(DEST)), Some(mac(100)));
    assert_eq!(status_of(&from_relay), UNSAID);

    let mut b = node(40, NOW);
    let from_b = hear(&mut b, LATER, 30, &from_relay).unwrap();
    assert_eq!(status_of(&from_b), UNSAID);
    hear(&mut a, LATER, 40, &from_b);
    assert_eq!(a.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

/// 5. An old relay hides a mark from a node that sent one. 30 hops out, 100
///    and 50 refuse their hops and send marks. 30, old, follows 100. 50 must
///    not take 30's offer.
#[test]
fn loop_5_an_old_relay_hides_a_mark_from_another_node_that_sent_one() {
    let mut a = node(100, NOW);
    let mut b = node(50, NOW);
    for (e, hop, ttl) in [(&mut a, 201, 21), (&mut b, 202, 10)] {
        hear(e, NOW, hop, &offer(10, 0, ttl, IN_ORDER));
        e.note_refused(NOW, mac(hop), true);
    }
    let from_a = hear(&mut a, LATER, 201, &offer(11, 0, 21, IN_ORDER)).unwrap();
    let from_b = hear(&mut b, LATER, 202, &offer(11, 0, 10, IN_ORDER)).unwrap();
    assert_eq!(status_of(&from_a), mark(100));
    assert_eq!(status_of(&from_b), mark(50));
    // 30, an old relay, follows 100 and says nothing.
    let from_old = offer(11, 0, 20, UNSAID);
    hear(&mut b, LATER, 30, &from_old);
    hear(&mut a, LATER, 50, &from_b);
    assert_ne!(b.next_hop(LATER, mac(DEST)), Some(mac(30)));
}

/// Hand `e` the advert `body` from `via`, and hold the re-flood: the node has
/// not yet passed the number on, so no bound of its own decides for it.
fn hear_held(e: &mut BatmanEngine<8>, now: Duration, via: u8, body: &[u8]) {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(mac(0xff).as_bytes());
    bytes.extend_from_slice(mac(via).as_bytes());
    bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    bytes.extend_from_slice(body);
    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
    let mut buf = [0u8; 256];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    e.handle_rx(now, frame, None, &mut reply, &mut ());
}

/// With nothing refused or marked, a short route at TQ 0 in good order is not
/// left for a shorter one of the same number that says nothing, which an old
/// relay may have hidden a mark from (wf-tjx8). Read by the guess alone, both
/// looked given up and the shorter won.
#[test]
fn a_route_in_good_order_is_not_left_for_a_shorter_one_of_its_number_that_says_nothing() {
    let mut e = node(100, NOW);
    hear_held(&mut e, NOW, 40, &offer(11, 0, 40, IN_ORDER));
    hear_held(&mut e, NOW, 50, &offer(11, 0, 45, UNSAID));
    assert_eq!(e.next_hop(NOW, mac(DEST)), Some(mac(40)));
}

/// Design 66 still holds where the shorter path that says nothing brought an
/// older number: its silence may be rule 5's rather than an old relay's, and
/// the shorter of two paths at 0 wins as before. Read by its status, the path
/// in good order would win, and design 66's grid keeps a loop.
#[test]
fn a_shorter_path_of_an_older_number_that_says_nothing_still_wins_at_tq_0() {
    let mut e = node(100, NOW);
    hear_held(&mut e, NOW, 50, &offer(10, 0, 45, UNSAID));
    hear_held(&mut e, NOW, 40, &offer(11, 0, 40, IN_ORDER));
    assert_eq!(e.next_hop(NOW, mac(DEST)), Some(mac(50)));
}

/// A longer path of an older number that says nothing does not put a path in
/// good order back under the guess: only a shorter one can be design 66's pair.
/// Read by the guess, the path in good order here would lose to a shorter one
/// of its number that says nothing.
#[test]
fn a_longer_path_of_an_older_number_that_says_nothing_leaves_good_order_alone() {
    let mut e = node(100, NOW);
    hear_held(&mut e, NOW, 5, &offer(10, 0, 35, UNSAID));
    hear_held(&mut e, NOW, 40, &offer(11, 0, 40, IN_ORDER));
    hear_held(&mut e, NOW, 50, &offer(11, 0, 45, UNSAID));
    assert_eq!(e.next_hop(NOW, mac(DEST)), Some(mac(40)));
}
