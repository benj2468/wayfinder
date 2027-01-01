//! Design 73 step 2: a node whose next hop is refused asks a proven neighbour
//! before it believes that neighbour gave its route up, and the neighbour
//! vouches only for a route it still holds in good order.
//!
//! The forger of `red_team.py`'s `attack_wormhole_forges_a_route_given_up` is
//! played by hand: node 1 refuses neighbour 2 (the tunnel), and a copy
//! claiming to come from neighbour 3 says the honest way was given up.

use crate::BatmanEngine;
use crate::EMIT_TTL;
use crate::RouteQuestion;
use crate::route_status_tests::DEST;
use crate::route_status_tests::IN_ORDER;
use crate::route_status_tests::LATER;
use crate::route_status_tests::NOW;
use crate::route_status_tests::UNSAID;
use crate::route_status_tests::hear;
use crate::route_status_tests::mac;
use crate::route_status_tests::mark;
use crate::route_status_tests::node;
use crate::route_status_tests::offer;
use crate::route_status_tests::refusing_2;
use crate::route_status_tests::status_of;

/// The mark a forger writes: nothing signs it, and no node may follow it.
const FORGED: u8 = 0xff;

fn question(neighbor: u8, seqno: u32) -> RouteQuestion {
    RouteQuestion {
        neighbor: mac(neighbor),
        destination: mac(DEST),
        seqno,
    }
}

/// Node 1, refusing 2, hears number 11 from 3 marked given up.
fn forged_at_1() -> BatmanEngine<8> {
    let mut e = refusing_2(1, NOW);
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 3, FORGED));
    e
}

// ── who asks (§4, "When") ──

/// The attack as it stands: the forged mark keeps the refused tunnel in use.
#[test]
fn a_forged_mark_keeps_the_refused_next_hop_until_vouched_for() {
    let e = forged_at_1();
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

/// A marked copy from a proven neighbour, while the next hop is refused,
/// raises one question, asked once.
#[test]
fn a_marked_copy_beside_a_refused_next_hop_raises_one_question() {
    let mut e = forged_at_1();
    assert_eq!(e.take_route_question(), Some(question(3, 11)));
    assert_eq!(e.take_route_question(), None);
    // A repeat of the same copy asks nothing more.
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 3, FORGED));
    assert_eq!(e.take_route_question(), None);
}

/// Status 1 at TQ 0 reads as given up by the guess, so it is asked about too:
/// the forger can write either.
#[test]
fn status_1_at_tq_0_raises_a_question_too() {
    let mut e = refusing_2(1, NOW);
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 3, UNSAID));
    assert_eq!(e.take_route_question(), Some(question(3, 11)));
}

/// A route in good order needs no vouch.
#[test]
fn a_copy_in_good_order_raises_no_question() {
    let mut e = refusing_2(1, NOW);
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 3, IN_ORDER));
    assert_eq!(e.take_route_question(), None);
}

/// Nothing is refused, so nothing needs asking.
#[test]
fn no_question_while_the_next_hop_is_not_refused() {
    let mut e = node(1, NOW);
    hear(&mut e, NOW, 2, &offer(10, 200, EMIT_TTL - 1, IN_ORDER));
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 3, FORGED));
    assert_eq!(e.take_route_question(), None);
}

/// An unproven neighbour could not be asked under a tag, and its path could
/// not be used anyway.
#[test]
fn no_question_to_an_unproven_neighbour() {
    let mut e = refusing_2(1, NOW);
    hear(&mut e, LATER, 77, &offer(11, 0, EMIT_TTL - 3, FORGED));
    assert_eq!(e.take_route_question(), None);
}

/// At most four questions wait at once.
#[test]
fn at_most_four_questions_wait() {
    let mut e = refusing_2(1, NOW);
    for seqno in 11..17 {
        hear(&mut e, LATER, 3, &offer(seqno, 0, EMIT_TTL - 3, FORGED));
    }
    let mut asked = 0;
    while e.take_route_question().is_some() {
        asked += 1;
    }
    assert!(asked <= 4, "{asked} questions");
}

/// Once vouched for, 3 is the next hop in use, and the forger marks its next
/// number too. The refused tunnel is still there to fall back on, so that copy
/// is asked about as well, or the route goes back into the tunnel every number.
#[test]
fn the_next_number_from_the_vouched_hop_is_asked_about_too() {
    let mut e = forged_at_1();
    let q = e.take_route_question().unwrap();
    e.note_route_vouch(LATER, q.neighbor, q.destination, q.seqno);
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(3)));
    hear(&mut e, LATER, 3, &offer(12, 0, EMIT_TTL - 3, FORGED));
    assert_eq!(e.take_route_question(), Some(question(3, 12)));
}

// ── what a vouch does (§4, "The asker accepts") ──

/// The fix: once 3 vouches for number 11, its path reads in good order and
/// beats the refused tunnel.
#[test]
fn a_vouch_for_the_question_asked_moves_the_route_off_the_refused_hop() {
    let mut e = forged_at_1();
    let q = e.take_route_question().unwrap();
    assert!(e.note_route_vouch(LATER, q.neighbor, q.destination, q.seqno));
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(3)));
}

/// A vouch nobody asked for changes nothing, even one that matches a question
/// still waiting to go out.
#[test]
fn a_vouch_nobody_asked_for_changes_nothing() {
    let mut e = forged_at_1();
    assert!(!e.note_route_vouch(LATER, mac(3), mac(DEST), 11));
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

/// Nor does a vouch for another number, another destination, or from another
/// neighbour.
#[test]
fn a_vouch_for_something_else_changes_nothing() {
    let mut e = forged_at_1();
    e.take_route_question().unwrap();
    assert!(!e.note_route_vouch(LATER, mac(3), mac(DEST), 10));
    assert!(!e.note_route_vouch(LATER, mac(3), mac(8), 11));
    assert!(!e.note_route_vouch(LATER, mac(5), mac(DEST), 11));
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

/// A vouch for a number the path has moved past says nothing of the new one.
#[test]
fn a_vouch_for_an_old_number_changes_nothing() {
    let mut e = forged_at_1();
    e.take_route_question().unwrap();
    hear(&mut e, LATER, 3, &offer(12, 0, EMIT_TTL - 3, FORGED));
    assert!(!e.note_route_vouch(LATER, mac(3), mac(DEST), 11));
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(2)));
}

/// A vouch is accepted once.
#[test]
fn a_vouch_is_accepted_once() {
    let mut e = forged_at_1();
    let q = e.take_route_question().unwrap();
    assert!(e.note_route_vouch(LATER, q.neighbor, q.destination, q.seqno));
    assert!(!e.note_route_vouch(LATER, q.neighbor, q.destination, q.seqno));
}

/// Further copies of the vouched number from that neighbour do not undo it:
/// the forger repeats her copy.
#[test]
fn a_further_mark_for_a_vouched_number_is_ignored() {
    let mut e = forged_at_1();
    let q = e.take_route_question().unwrap();
    e.note_route_vouch(LATER, q.neighbor, q.destination, q.seqno);
    hear(&mut e, LATER, 3, &offer(11, 0, EMIT_TTL - 3, FORGED));
    assert_eq!(e.next_hop(LATER, mac(DEST)), Some(mac(3)));
    assert_eq!(e.take_route_question(), None);
}

// ── who answers (§4, "The neighbour answers only if") ──

/// A relay that passed the route on in good order, through a next hop that is
/// fine, vouches for it.
#[test]
fn a_relay_in_good_order_vouches() {
    let mut e = node(5, NOW);
    hear(&mut e, NOW, 2, &offer(11, 200, EMIT_TTL - 1, IN_ORDER)).unwrap();
    assert!(e.vouches(NOW, mac(1), mac(DEST)));
}

/// A relay whose route runs through the asker stays silent: vouching would
/// hand the asker its own route back.
#[test]
fn a_relay_whose_route_runs_through_the_asker_stays_silent() {
    let mut e = node(5, NOW);
    hear(&mut e, NOW, 2, &offer(11, 200, EMIT_TTL - 1, IN_ORDER)).unwrap();
    assert!(!e.vouches(NOW, mac(2), mac(DEST)));
}

/// A relay that gave the route up is silent, so honest nodes get no new way
/// to loop.
#[test]
fn a_relay_that_gave_the_route_up_stays_silent() {
    let mut e = refusing_2(5, NOW);
    let out = hear(&mut e, LATER, 2, &offer(11, 200, EMIT_TTL - 1, IN_ORDER)).unwrap();
    assert_eq!(status_of(&out), mark(5));
    assert!(!e.vouches(LATER, mac(1), mac(DEST)));
}

/// A relay that passed on a mark it was handed stays silent too.
#[test]
fn a_relay_that_passed_a_mark_on_stays_silent() {
    let mut e = node(5, NOW);
    hear(&mut e, NOW, 2, &offer(11, 0, 40, mark(7))).unwrap();
    assert!(!e.vouches(NOW, mac(1), mac(DEST)));
}

/// A relay with no route says nothing.
#[test]
fn a_relay_with_no_route_stays_silent() {
    let e = node(5, NOW);
    assert!(!e.vouches(NOW, mac(1), mac(DEST)));
}
