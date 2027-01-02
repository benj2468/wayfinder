//! Design 27 §11's exchange tests, as design 70 §3.3 changes them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use interfaces::frame::Mac;
use wayfinder_auth::Authority;
use wayfinder_linksec::Refusal;

/// The link header in front of a body.
const LINK_HEADER: usize = 14;

fn lens(frames: &[Frame]) -> Vec<usize> {
    frames.iter().map(|f| f.body.len() + LINK_HEADER).collect()
}

/// Flip the last signature byte of `whose` certificate in `f`.
fn spoil(f: &mut Frame, whose: &Node) {
    let cert = whose.members.cert.to_bytes();
    let at = f
        .body
        .windows(cert.len())
        .position(|w| w == cert)
        .expect("the certificate travels in the frame");
    f.body[at + cert.len() - 1] ^= 1;
}

/// Ask for `a`'s current key: the request `b` emits on hearing a frame.
fn request(a: &mut Node, b: &mut Node, now: u64) -> Frame {
    let f = a.broadcast(b"x");
    let (got, mut out) = b.hear(&f, now);
    assert_eq!(got, Err(Refusal::NoSa));
    assert_eq!(out.len(), 1);
    out.remove(0)
}

#[test]
fn first_contact_keys_both_ways_in_three_messages_at_the_specified_sizes() {
    let (mut a, mut b) = pair();
    let msgs = exchange(&mut a, &mut b, 0);
    // KeyReq with certificate, KeyResp with certificate and `want`, KeyResp.
    assert_eq!(lens(&msgs), [194, 278, 114]);
    assert!(b.hear(&a.broadcast(b"a"), 1).0.is_ok());
    assert!(a.hear(&b.broadcast(b"b"), 1).0.is_ok());
}

#[test]
fn on_ble_every_message_fits_270_bytes() {
    let mut a = node_of(&authority(), 2, 1, BLE);
    let mut b = node_of(&authority(), 3, 1, BLE);
    a.learn(&b);
    b.learn(&a);
    let msgs = exchange(&mut a, &mut b, 0);
    // `want` would make 278: the answer goes alone and asks separately. The
    // separate request carries `a`'s certificate, so its answer does too.
    assert_eq!(lens(&msgs), [194, 262, 194, 262]);
    assert!(lens(&msgs).iter().all(|&n| n <= 270));
    assert!(a.hear(&b.broadcast(b"b"), 1).0.is_ok());
}

#[test]
fn later_exchanges_omit_the_certificates() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    // A new neighbour's revocation mints new keys on both.
    a.sec.on_revocation([9; 8], 1);
    let msgs = exchange(&mut a, &mut b, 400_000);
    assert_eq!(lens(&msgs), [46, 114]);
}

#[test]
fn a_replayed_response_does_not_answer_a_new_request() {
    let (mut a, mut b) = pair();
    let req = request(&mut a, &mut b, 0);
    let (_, old) = a.hear(&req, 0);
    let newer = request(&mut a, &mut b, 400_000);
    assert_ne!(newer, req);
    assert_eq!(b.hear(&old[0], 400_000).0, Err(Refusal::Unsolicited));
    assert_eq!(b.sec.keys_held(), 0);
}

#[test]
fn of_two_responses_only_the_newest_requests_installs_and_windows_never_lower() {
    let (mut a, mut b) = pair();
    let r1 = request(&mut a, &mut b, 0);
    let (_, resp1) = a.hear(&r1, 0);
    let between = a.broadcast(b"between");
    let r2 = request(&mut a, &mut b, 400_000);
    let (_, resp2) = a.hear(&r2, 400_000);
    assert_eq!(b.hear(&resp2[0], 400_000).0, Ok(None));
    assert_eq!(b.hear(&resp1[0], 400_000).0, Err(Refusal::Unsolicited));
    assert_eq!(b.hear(&between, 400_000).0, Err(Refusal::Late));
}

#[test]
fn a_response_wrapped_for_another_pair_does_not_open() {
    let (mut a, mut b) = pair();
    let req = request(&mut a, &mut b, 0);
    let (_, resp) = a.hear(&req, 0);
    // Flip a byte of the wrapped key, and of the header it authenticates.
    let len = resp[0].body.len();
    for i in [len - 1, len - 20, 3, 20] {
        let mut bad = resp[0].clone();
        bad.body[i] ^= 1;
        assert!(b.hear(&bad, 0).0.is_err(), "byte {i}");
        assert_eq!(b.sec.keys_held(), 0);
    }
    // A pairwise key that is not the one the response was wrapped under.
    let good = b.members.cache[&a.mac.0];
    b.members.cache.get_mut(&a.mac.0).unwrap().key = [5; 32];
    assert_eq!(b.hear(&resp[0], 0).0, Err(Refusal::NotValid));
    b.members.cache.insert(a.mac.0, good);
    assert_eq!(b.hear(&resp[0], 0).0, Ok(None), "the request still stands");
}

#[test]
fn a_certificate_that_does_not_name_the_sender_is_refused_both_ways() {
    let (mut a, mut b) = pair();
    let mut m = node(4);
    m.learn(&a);
    m.learn(&b);
    // M answers B's request to A, claiming to be A.
    let req = request(&mut a, &mut b, 0);
    let mut to_m = req.clone();
    to_m.dst = m.mac;
    let (got, mut resp) = m.hear(&to_m, 0);
    assert_eq!(got, Ok(None));
    resp[0].src = a.mac;
    assert_eq!(b.hear(&resp[0], 0).0, Err(Refusal::Untrusted));
    assert_eq!(b.sec.keys_held(), 0);
    // M replays B's request as its own.
    let mut forged = req.clone();
    forged.src = m.mac;
    let (got, out) = a.hear(&forged, 0);
    assert_eq!(got, Err(Refusal::Untrusted));
    assert!(out.is_empty());
}

#[test]
fn a_revoked_or_wrong_mesh_certificate_is_refused_before_any_x25519() {
    let (mut a, mut b) = pair();
    let stranger_ca = Authority::from_seed(&[8; 32], MESH);
    let mut stranger = node_of(&stranger_ca, 6, 1, RADIO);
    stranger.learn(&a);
    let f = a.broadcast(b"x");
    // The stranger asks with a certificate from another mesh's root.
    let (_, req) = stranger.hear(&f, 0);
    let before = a.members.agreements.get();
    assert_eq!(a.hear(&req[0], 0).0, Err(Refusal::Untrusted));
    assert_eq!(a.members.agreements.get(), before);
    // B is revoked. A period later, so the check is not refused by the budget
    // the stranger spent.
    a.members.cache.clear();
    a.members.revoked.insert(b.members.cert.fingerprint());
    let (_, req) = b.hear(&f, 300_000);
    let (got, out) = a.hear(&req[0], 300_000);
    assert_eq!(got, Err(Refusal::Untrusted));
    assert!(out.is_empty());
    assert_eq!(a.members.agreements.get(), before);
}

#[test]
fn need_cert_brings_the_certificate_on_the_retry() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    // A reboots and has not yet heard B's certificate again.
    let mut a = node_of(&authority(), 2, 2, RADIO);
    let req = request(&mut a, &mut b, 400_000);
    assert_eq!(req.body.len() + LINK_HEADER, 46);
    let (got, need) = a.hear(&req, 400_000);
    assert_eq!(got, Ok(None));
    assert_eq!(lens(&need), [33]);
    let (got, retry) = b.hear(&need[0], 400_000);
    assert_eq!(got, Ok(None));
    assert_eq!(lens(&retry), [194]);
    let (_, resp) = a.hear(&retry[0], 400_000);
    assert_eq!(b.hear(&resp[0], 400_000).0, Ok(None));
    assert!(b.hear(&a.broadcast(b"x"), 400_001).0.is_ok());
}

/// A repeat is never answered: a recorded message must not cost airtime, on
/// any later day.
#[test]
fn a_repeated_request_or_response_gets_no_second_answer() {
    let (mut a, mut b) = pair();
    let req = request(&mut a, &mut b, 0);
    let (_, resp) = a.hear(&req, 0);
    let (got, out) = a.hear(&req, 1);
    assert_eq!(got, Err(Refusal::Unsolicited));
    assert!(out.is_empty());
    let (_, third) = b.hear(&resp[0], 0);
    assert_eq!(third.len(), 1);
    // At once, and after the budget has refilled.
    for now in [1, 300_000] {
        let (got, again) = b.hear(&resp[0], now);
        assert_eq!(got, Err(Refusal::Unsolicited), "at {now}");
        assert!(again.is_empty());
    }
}

/// Member certificates cross the air in the clear, so an outsider can replay
/// any of them with the member's MAC as source.
#[test]
fn replayed_certificates_of_non_neighbors_take_no_slot_and_one_answer() {
    let mut hub = node(2);
    // One more than the hub's nine peer slots.
    let mut replayed = Vec::new();
    for id in 10..20 {
        let mut member = node(id);
        member.learn(&hub);
        let (_, req) = member.hear(&hub.broadcast(b"x"), 0);
        replayed.push(req[0].clone());
    }
    let answers: usize = replayed.iter().map(|f| hub.hear(f, 0).1.len()).sum();
    assert_eq!(answers, 1);
    assert_eq!(hub.members.agreements.get(), 1);
    assert!(hub.members.cache.is_empty(), "nobody became a neighbour");

    let mut b = node(3);
    hub.learn(&b);
    b.learn(&hub);
    assert_eq!(exchange(&mut hub, &mut b, 0).len(), 3);
    assert!(hub.hear(&b.broadcast(b"b"), 1).0.is_ok());
}

#[test]
fn the_first_unknown_frame_from_a_certified_neighbor_asks_once() {
    let (mut a, mut b) = pair();
    let f = a.broadcast(b"x");
    assert_eq!(b.hear(&f, 0).1.len(), 1);
    assert!(b.hear(&f, 1).1.is_empty(), "one outstanding request");
    // A MAC with no verified certificate triggers nothing and costs nothing.
    let mut stranger = node(7);
    let (got, out) = b.hear(&stranger.broadcast(b"x"), 2);
    assert_eq!(got, Err(Refusal::NoSa));
    assert!(out.is_empty());
}

#[test]
fn a_flood_of_forged_frames_stays_within_the_budget() {
    let (mut a, mut b) = pair();
    let f = a.broadcast(b"x");
    let mut sent = 0;
    // Ten minutes of forgeries, each naming a fresh key id.
    for i in 0..6_000u32 {
        let mut forged = f.clone();
        forged.body[1..5].copy_from_slice(&i.to_be_bytes());
        sent += b.hear(&forged, u64::from(i) * 100).1.len();
    }
    // One at once and the spare after `RETRY_MS`, then one every five minutes.
    assert_eq!(sent, 3);
}

#[test]
fn a_flood_of_requests_is_answered_within_the_budget_and_keeps_no_state() {
    let (mut a, mut b) = pair();
    let req = request(&mut a, &mut b, 0);
    let mut answers = 0;
    for i in 0..200u32 {
        // Forged: a fresh request nonce each time.
        let mut forged = req.clone();
        forged.body[10..14].copy_from_slice(&i.to_be_bytes());
        answers += a.hear(&forged, u64::from(i)).1.len();
        // And from MACs nobody certified.
        forged.src = Mac([2, 0, 0, 0, i as u8, 1]);
        assert!(a.hear(&forged, u64::from(i)).1.is_empty());
    }
    // The neighbour's answer and the spare.
    assert_eq!(answers, 2);
    assert_eq!(a.sec.keys_held(), 0);
}

#[test]
fn a_superseded_key_id_is_answered_with_the_current_one_and_not_asked_again() {
    let (mut a, mut b) = pair();
    let stale = a.broadcast(b"old key");
    a.sec.on_revocation([9; 8], 0);
    let (_, req) = b.hear(&stale, 0);
    let (_, resp) = a.hear(&req[0], 0);
    assert_eq!(b.hear(&resp[0], 0).0, Ok(None));
    assert!(b.hear(&a.broadcast(b"new"), 1).0.is_ok());
    let (got, out) = b.hear(&stale, 1_000_000);
    assert_eq!(got, Err(Refusal::NoSa));
    assert!(out.is_empty());
}

#[test]
fn a_newer_key_retires_the_older() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    let old = a.broadcast(b"old");
    a.sec.on_revocation([9; 8], 1);
    exchange(&mut a, &mut b, 400_000);
    assert_eq!(b.sec.keys_held(), 1);
    assert_eq!(b.hear(&old, 400_001).0, Err(Refusal::NoSa));
}

#[test]
fn a_revocation_drops_that_certificates_keys_mints_new_ones_and_refuses_it() {
    let (mut a, mut b) = pair();
    let mut c = node(4);
    a.learn(&c);
    c.learn(&a);
    exchange(&mut a, &mut b, 0);
    let held = a.sec.keys_held();
    assert_eq!(held, 1);
    let key_id = a.sec.key_id(0).unwrap();
    let fpr = b.members.cert.fingerprint();
    a.members.revoked.insert(fpr);
    a.sec.on_revocation(fpr, 1);
    assert_eq!(a.sec.keys_held(), 0);
    assert_ne!(a.sec.key_id(0).unwrap(), key_id);
    assert_eq!(a.hear(&b.broadcast(b"x"), 2).0, Err(Refusal::NoSa));
    let (_, req) = b.hear(&a.broadcast(b"x"), 400_000);
    // Without its certificate `a` can only ask for it, and then refuses it.
    let (_, need) = a.hear(&req[0], 400_000);
    let (_, retry) = b.hear(&need[0], 400_000);
    let (got, out) = a.hear(&retry[0], 400_000);
    assert_eq!(got, Err(Refusal::Untrusted));
    assert!(out.is_empty());
}

#[test]
fn a_new_revocation_refills_the_budget_and_a_forgotten_neighbor_costs_anew() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    // The spare goes on the first new key of A's; a second must wait five
    // minutes.
    a.sec.on_revocation([9; 8], 1);
    assert_eq!(b.hear(&a.broadcast(b"x"), 2).1.len(), 1);
    a.sec.on_revocation([8; 8], 3);
    let f = a.broadcast(b"x");
    assert!(b.hear(&f, 10_000).1.is_empty());
    b.sec.on_revocation([9; 8], 10_000);
    assert_eq!(b.hear(&f, 10_001).1.len(), 1);
    b.sec.forget(a.mac);
    assert_eq!(b.sec.keys_held(), 0);
}

#[test]
fn a_full_key_table_refuses_and_evicts_nothing() {
    let mut hub = node(2);
    let mut peers: Vec<Node> = (10..19).map(node).collect();
    // Nine neighbours, room for eight keys.
    for (i, p) in peers.iter_mut().enumerate() {
        p.learn(&hub);
        hub.learn(p);
        let f = p.broadcast(b"x");
        let (_, req) = hub.hear(&f, 0);
        let (_, resp) = p.hear(&req[0], 0);
        let want = if i < 8 {
            Ok(None)
        } else {
            Err(Refusal::TableFull)
        };
        assert_eq!(hub.hear(&resp[0], 0).0, want, "neighbour {i}");
    }
    assert_eq!(hub.sec.keys_held(), 8);
    for p in &mut peers[..8] {
        assert!(hub.hear(&p.broadcast(b"y"), 1).0.is_ok());
    }
    assert_eq!(hub.hear(&peers[8].broadcast(b"y"), 1).0, Err(Refusal::NoSa));
}

#[test]
fn a_neighbor_with_no_key_goes_before_a_rekey() {
    let (mut hub, mut b) = pair();
    let mut c = node(4);
    hub.learn(&c);
    c.learn(&hub);
    exchange(&mut b, &mut hub, 0);
    // C's answer is lost, and so is the spare's retry, so the hub still
    // holds no key for it.
    let lost = request(&mut c, &mut hub, 1);
    assert_eq!(lost.dst, c.mac);
    assert_eq!(request(&mut c, &mut hub, 5_001).dst, c.mac);
    b.sec.on_revocation([9; 8], 2);
    assert!(hub.hear(&c.broadcast(b"x"), 200_000).1.is_empty());
    // One request has refilled: it is C's, although B asks first.
    assert!(hub.hear(&b.broadcast(b"x"), 300_001).1.is_empty());
    assert_eq!(hub.hear(&c.broadcast(b"x"), 300_002).1.len(), 1);
}

/// A neighbour is one only on the interface its adverts are heard on, so
/// frames forged in its name on another interface take no slot and no budget
/// there (design 70 §3.3: one request and one answer per certified neighbour,
/// for each interface).
#[test]
fn a_neighbor_heard_on_one_interface_is_a_stranger_on_another() {
    let mut hub = node(2);
    assert!(hub.sec.enable(1, RADIO));
    let mut peers: Vec<Node> = (10..19).map(node).collect();
    for p in &mut peers {
        p.learn(&hub);
        hub.learn(p);
    }
    for p in &mut peers {
        let (got, out) = hub.hear_on(1, &p.broadcast(b"x"), 0);
        assert_eq!(got, Err(Refusal::NoSa));
        assert!(out.is_empty(), "no request on an interface it is not on");
    }
    for (i, p) in peers.iter_mut().enumerate() {
        let (got, out) = hub.hear(&p.broadcast(b"y"), 1);
        assert_eq!(got, Err(Refusal::NoSa), "neighbour {i}");
        assert_eq!(out.len(), 1, "neighbour {i}");
    }
}

/// A `NeedCert` carries only the request nonce, which went out in the clear,
/// so a forged one must not void the answer already on its way.
#[test]
fn a_forged_need_cert_does_not_void_the_answer_in_flight() {
    let (mut a, mut b) = pair();
    exchange(&mut a, &mut b, 0);
    a.sec.on_revocation([9; 8], 1);
    let req = request(&mut a, &mut b, 400_000);
    let (_, resp) = a.hear(&req, 400_000);
    // What an outsider can send as `a`: the same bytes as a node that holds
    // no certificate of `b`'s.
    let mut blind = node_of(&authority(), 2, 2, RADIO);
    let (_, need) = blind.hear(&req, 400_000);
    assert_eq!(lens(&need), [33]);
    let (got, retry) = b.hear(&need[0], 400_000);
    assert_eq!(got, Ok(None));
    assert_eq!(b.hear(&resp[0], 400_000).0, Ok(None));
    assert!(b.hear(&a.broadcast(b"x"), 400_001).0.is_ok());
    // And the retry is the request `a` has already answered.
    assert_eq!(a.hear(&retry[0], 400_001).0, Err(Refusal::Unsolicited));
}

/// A certificate we do not hold costs a signature check. The check is paid
/// from the budget its answer would spend, before it is made, whether the MAC
/// is a neighbour's or a stranger's.
#[test]
fn a_flood_of_spoiled_certificates_costs_a_signature_check_only_within_the_budget() {
    let (mut a, mut b) = pair();
    let mut c = node(4);
    c.learn(&a);
    for asker in [&mut b, &mut c] {
        let mut spoiled = request(&mut a, asker, 0);
        spoil(&mut spoiled, asker);
        for i in 0..200u32 {
            let mut forged = spoiled.clone();
            forged.body[10..14].copy_from_slice(&i.to_be_bytes());
            assert!(a.hear(&forged, u64::from(i)).1.is_empty());
        }
    }
    // One answer for the neighbour and the spare, one for a stranger.
    assert_eq!(a.members.verifies.get(), 3);
}

/// The same for the answers to a request of ours: its nonce is in the clear
/// until the answer lands, and a forged answer does not void the request.
#[test]
fn a_flood_of_spoiled_answers_costs_one_signature_check_per_request() {
    let (mut a, mut b) = pair();
    let req = request(&mut a, &mut b, 0);
    let (_, resp) = a.hear(&req, 0);
    // A certificate b does not hold: a's, renewed.
    let mut spoiled = resp[0].clone();
    spoil(&mut spoiled, &a);
    let before = b.members.verifies.get();
    for i in 0..200u64 {
        assert!(b.hear(&spoiled, i).0.is_err());
    }
    assert_eq!(b.members.verifies.get() - before, 1);
    assert_eq!(b.hear(&resp[0], 200).0, Ok(None));
}

/// The cost design 27 §4.3.1 item 8 states: while `a`'s renewed certificate is
/// not yet the one `b` holds, one spoiled copy of the answer spends the
/// request's one signature check and the genuine answer is refused. `b` asks
/// again with the interface's spare request once the retry window has passed
/// (wf-qft1), not after the five-minute refill.
#[test]
fn a_forged_answer_voids_one_carrying_a_certificate_we_do_not_hold() {
    let (mut a, mut b) = pair();
    b.members.cache.get_mut(&a.mac.0).unwrap().fingerprint = [7; 8];
    let req = request(&mut a, &mut b, 0);
    let (_, resp) = a.hear(&req, 0);
    let mut spoiled = resp[0].clone();
    spoil(&mut spoiled, &a);
    assert!(b.hear(&spoiled, 0).0.is_err());
    assert_eq!(b.hear(&resp[0], 0).0, Err(Refusal::RateLimited));
    assert!(b.hear(&a.broadcast(b"x"), 4_999).1.is_empty());
    let again = request(&mut a, &mut b, 5_000);
    settle(&mut a, &mut b, vec![again], 5_000);
    assert!(b.hear(&a.broadcast(b"x"), 5_001).0.is_ok());
}

/// Deliver `queue` and every reply it draws, all at `now`.
fn settle(a: &mut Node, b: &mut Node, mut queue: Vec<Frame>, now: u64) {
    while !queue.is_empty() {
        let f = queue.remove(0);
        let to = if f.dst == a.mac { &mut *a } else { &mut *b };
        let (got, replies) = to.hear(&f, now);
        assert_eq!(got, Ok(None), "key message refused");
        queue.extend(replies);
    }
}

/// wf-qft1: a node with one neighbour has a budget of one request and one
/// answer, so a lost answer used to leave the neighbour unread until the
/// five-minute refill. The spare request and answer ask again after
/// `RETRY_MS`, and both directions key.
#[test]
fn a_lost_answer_is_asked_for_again_after_the_retry_window() {
    let (mut a, mut b) = pair();
    let req = request(&mut a, &mut b, 0);
    let (_, lost) = a.hear(&req, 0);
    assert_eq!(lost.len(), 1);
    assert!(b.hear(&a.broadcast(b"x"), 4_999).1.is_empty());
    let again = request(&mut a, &mut b, 5_000);
    settle(&mut a, &mut b, vec![again], 5_000);
    assert!(b.hear(&a.broadcast(b"a"), 5_001).0.is_ok());
    assert!(a.hear(&b.broadcast(b"b"), 5_001).0.is_ok());
}

/// wf-qft1's other direction: the third message, which carries the
/// requester's key back, is lost. The responder asks again after `RETRY_MS`.
#[test]
fn a_lost_third_message_is_asked_for_again_after_the_retry_window() {
    let (mut a, mut b) = pair();
    let req = request(&mut a, &mut b, 0);
    let (_, resp) = a.hear(&req, 0);
    let (got, third) = b.hear(&resp[0], 0);
    assert_eq!(got, Ok(None));
    assert_eq!(third.len(), 1, "the third message, lost");
    assert!(a.hear(&b.broadcast(b"b"), 4_999).1.is_empty());
    let again = request(&mut b, &mut a, 5_000);
    settle(&mut a, &mut b, vec![again], 5_000);
    assert!(a.hear(&b.broadcast(b"b"), 5_001).0.is_ok());
}
