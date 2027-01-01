//! Design 73 §4 at the router: the guards `handle_route_query` and
//! `poll_route_question` put around the engine's question and vouch.
//!
//! The engine's half (who asks, who vouches, what a vouch changes) is pinned in
//! `batman::route_vouch_tests`. Here the engine state is set up directly, with
//! unsigned adverts handed to `batman.handle_rx`, because what is under test is
//! the router around it: the auth and address guards, the link gates and the
//! interface a frame leaves on. The pairwise tag is checked a layer down, in
//! `wayfinder-driver-core`'s `strip_directed`, and pinned there.

use core::time::Duration;

use batman::RouteQuestion;
use batman::wire::BATMAN_VERSION;
use batman::wire::BatmanOgmPacket;
use batman::wire::BatmanPacketType;
use batman::wire::ROUTE_GIVEN_UP;
use batman::wire::ROUTE_IN_ORDER;
use batman::wire::stamp_route_via;
use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use wayfinder_auth::Authority;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::CentralRouter;
use crate::ETH_P_BATMAN;
use crate::auth;
use crate::auth::testutil::mac;
use crate::features::LinkFeatures;

const NOW: Duration = Duration::from_secs(100);
const LATER: Duration = Duration::from_secs(101);
/// The destination every test routes toward.
const DEST: u8 = 9;
/// The asking node, the refused hop, and the proven neighbour asked.
const ASKER: u8 = 1;
const REFUSED: u8 = 2;
const ASKED: u8 = 3;
/// The interface the asked neighbour proved itself on, not the one its
/// adverts came in on, so a test can tell the two apart.
const PROVEN_IFACE: usize = 1;

/// An advert of `DEST`'s number `seqno` with `status` in its `RouteVia` record.
fn offer(seqno: u32, tq: u8, status: u8) -> Vec<u8> {
    let mut tail = [0u8; 32];
    let len = stamp_route_via(&[], &mut tail, mac(200), status).unwrap();
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 40,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq,
        tvlv_len: (len as u16).to_be(),
    };
    [ogm.as_bytes(), &tail[..len]].concat()
}

fn link_bytes(dst: Mac, src: Mac, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(dst.as_bytes());
    bytes.extend_from_slice(src.as_bytes());
    bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// Hand `r`'s engine the advert `body` from `via` on interface 0, past the
/// router's signature check, and pass on what it would re-flood.
fn hear(r: &mut CentralRouter, now: Duration, via: u8, body: &[u8]) {
    let bytes = link_bytes(Mac::BROADCAST, mac(via), body);
    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
    let mut buf = [0u8; 256];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    r.batman.handle_rx(now, frame, None, &mut reply, &mut ());
    if reply.protocol != ETH_P_BATMAN {
        return;
    }
    let held = reply.payload[..body.len()].to_vec();
    let mut out = [0u8; 256];
    if let Some(len) = r.batman.refresh_reflood(now, &held, &mut out) {
        r.batman.note_reflooded(now, &out[..len]);
    }
}

fn router(n: u8, with_auth: bool) -> CentralRouter {
    let mut r = CentralRouter::new(mac(n));
    if with_auth {
        let authority = Authority::from_seed(&[1; 32], 0xABCD);
        r.set_auth(auth::testutil::member(&authority, n, mac(n), 100_000));
    }
    r.batman.set_require_proof(true);
    r
}

/// The asker, `mac(1)`: it used `REFUSED` for number 10 and now refuses it,
/// and `ASKED` has just brought number 11 marked given up. One question waits.
fn asker(with_auth: bool) -> CentralRouter {
    let mut r = router(ASKER, with_auth);
    r.batman.note_proven(NOW, mac(REFUSED), 0);
    r.batman.note_proven(NOW, mac(ASKED), PROVEN_IFACE);
    hear(&mut r, NOW, REFUSED, &offer(10, 200, ROUTE_IN_ORDER));
    r.batman.note_refused(NOW, mac(REFUSED), true);
    hear(&mut r, LATER, ASKED, &offer(11, 0, ROUTE_GIVEN_UP | 0x7f));
    assert_eq!(
        r.batman.next_hop(LATER, mac(DEST)),
        Some(mac(REFUSED)),
        "precondition: the forged mark keeps the refused hop"
    );
    r
}

/// The asked neighbour, `mac(3)`: its route to `DEST` runs through `mac(5)`,
/// in good order, and it passed that on.
fn asked() -> CentralRouter {
    let mut r = router(ASKED, true);
    r.batman.note_proven(NOW, mac(5), 0);
    hear(&mut r, NOW, 5, &offer(11, 200, ROUTE_IN_ORDER));
    assert_eq!(r.batman.next_hop(NOW, mac(DEST)), Some(mac(5)));
    r
}

fn query(kind: BatmanPacketType, seqno: u32) -> Vec<u8> {
    let q = RouteQuestion {
        neighbor: mac(0),
        destination: mac(DEST),
        seqno,
    };
    let mut buf = [0u8; 32];
    auth::route_vouch::build(kind, mac(0), &q, &mut buf)
        .unwrap()
        .payload
        .to_vec()
}

/// What `r` sends back for `payload` from `src` to `dst` on `iface`: the
/// frame's type, its link `dst`, and the interface it is pinned to.
fn receive(
    r: &mut CentralRouter,
    iface: usize,
    dst: Mac,
    src: Mac,
    payload: &[u8],
) -> Option<(u8, Mac, Option<usize>)> {
    let bytes = link_bytes(dst, src, payload);
    let frame = LinkFrame::ref_from_bytes(&bytes).unwrap();
    let mut tx = [0u8; 512];
    let out = r.handle_frame(LATER, iface, frame, &mut tx, &mut ());
    out.forward
        .map(|f| (f.payload[0], f.dst, out.pin_egress_iface))
}

fn vouch_from_asked(r: &mut CentralRouter, dst: Mac) {
    let vouch = query(BatmanPacketType::RouteVouch, 11);
    assert_eq!(receive(r, PROVEN_IFACE, dst, mac(ASKED), &vouch), None);
}

// ── poll_route_question ──

/// The question goes to the neighbour it is about, on the interface that
/// neighbour proved itself on, and is asked once.
#[test]
fn a_question_goes_out_on_the_neighbours_proven_interface() {
    let mut r = asker(true);
    let mut tx = [0u8; 64];
    let (iface, frame) = r.poll_route_question(LATER, &mut tx).expect("one is due");
    assert_eq!(iface, PROVEN_IFACE);
    assert_eq!(frame.dst, mac(ASKED));
    assert_eq!(
        auth::route_vouch::parse(mac(ASKED), frame.payload),
        Some(RouteQuestion {
            neighbor: mac(ASKED),
            destination: mac(DEST),
            seqno: 11,
        })
    );
    assert_eq!(frame.payload[0], BatmanPacketType::RouteQuestion.as_u8());
    assert!(r.poll_route_question(LATER, &mut tx).is_none());
}

/// With auth off nothing is asked: there is no tag to ask under.
#[test]
fn no_question_is_asked_with_auth_off() {
    let mut r = asker(false);
    assert!(r.poll_route_question(LATER, &mut [0u8; 64]).is_none());
}

/// A node that must be enrolled and is not asks nothing, whatever its engine
/// holds. (A self-revocation drops the auth state and resets the engine, so
/// that lock is this one too.)
#[test]
fn no_question_is_asked_while_locked() {
    let mut r = asker(false);
    r.set_require_auth(true);
    assert!(r.auth_locked());
    assert!(r.batman.route_question_due(), "precondition: one is queued");
    assert!(r.poll_route_question(LATER, &mut [0u8; 64]).is_none());
}

/// A question whose neighbour has no proven interface any more is dropped, not
/// kept due: the loop ends, and the next poll asks nothing either.
#[test]
fn a_question_with_no_interface_is_dropped() {
    let mut r = asker(true);
    let long_after = LATER + Duration::from_secs(100_000);
    assert_eq!(r.batman.proven_interface(long_after, mac(ASKED)), None);
    assert!(r.poll_route_question(long_after, &mut [0u8; 64]).is_none());
    assert!(!r.batman.route_question_due());
}

/// A link that carries no data out asks nothing on it, and the question is
/// not left due to spin the timer.
#[test]
fn a_question_is_not_sent_where_tx_data_is_off() {
    let mut r = asker(true);
    r.set_link_features(
        PROVEN_IFACE,
        LinkFeatures {
            tx_data: false,
            ..LinkFeatures::default()
        },
    );
    assert!(r.poll_route_question(LATER, &mut [0u8; 64]).is_none());
    assert!(!r.batman.route_question_due());
}

// ── handle_route_query: the vouch ──

/// A vouch for the question asked moves the route off the refused hop.
#[test]
fn a_vouch_for_a_question_asked_moves_the_route() {
    let mut r = asker(true);
    r.poll_route_question(LATER, &mut [0u8; 64]).unwrap();
    vouch_from_asked(&mut r, mac(ASKER));
    assert_eq!(r.batman.next_hop(LATER, mac(DEST)), Some(mac(ASKED)));
}

/// With auth off a vouch credits nothing, even for a question the engine holds
/// as asked: untagged, it proves nothing.
#[test]
fn a_vouch_credits_nothing_with_auth_off() {
    let mut r = asker(false);
    r.batman
        .take_route_question()
        .expect("the engine queued one");
    vouch_from_asked(&mut r, mac(ASKER));
    assert_eq!(r.batman.next_hop(LATER, mac(DEST)), Some(mac(REFUSED)));
}

/// A vouch addressed to another node credits nothing here.
#[test]
fn a_vouch_for_another_node_credits_nothing() {
    let mut r = asker(true);
    r.poll_route_question(LATER, &mut [0u8; 64]).unwrap();
    for dst in [mac(77), Mac::BROADCAST] {
        vouch_from_asked(&mut r, dst);
    }
    assert_eq!(r.batman.next_hop(LATER, mac(DEST)), Some(mac(REFUSED)));
}

/// A vouch for a question never sent credits nothing.
#[test]
fn a_vouch_before_the_question_is_sent_credits_nothing() {
    let mut r = asker(true);
    vouch_from_asked(&mut r, mac(ASKER));
    assert_eq!(r.batman.next_hop(LATER, mac(DEST)), Some(mac(REFUSED)));
}

// ── handle_route_query: the question ──

/// A question about a route held in good order is vouched for, back to the
/// asker, pinned to the interface it came in on.
#[test]
fn a_question_is_vouched_for_back_where_it_came_from() {
    let mut r = asked();
    let question = query(BatmanPacketType::RouteQuestion, 11);
    assert_eq!(
        receive(&mut r, 2, mac(ASKED), mac(ASKER), &question),
        Some((BatmanPacketType::RouteVouch.as_u8(), mac(ASKER), Some(2)))
    );
}

/// With auth off a question gets no vouch.
#[test]
fn a_question_gets_no_vouch_with_auth_off() {
    let mut r = router(ASKED, false);
    r.batman.note_proven(NOW, mac(5), 0);
    hear(&mut r, NOW, 5, &offer(11, 200, ROUTE_IN_ORDER));
    let question = query(BatmanPacketType::RouteQuestion, 11);
    assert_eq!(receive(&mut r, 0, mac(ASKED), mac(ASKER), &question), None);
}

/// A question addressed to another node gets no vouch from this one.
#[test]
fn a_question_for_another_node_gets_no_vouch() {
    let mut r = asked();
    let question = query(BatmanPacketType::RouteQuestion, 11);
    for dst in [mac(77), Mac::BROADCAST] {
        assert_eq!(receive(&mut r, 0, dst, mac(ASKER), &question), None);
    }
}

/// A link that takes no data in carries no vouch for data into this node.
#[test]
fn no_vouch_where_rx_data_is_off() {
    let mut r = asked();
    r.set_link_features(
        2,
        LinkFeatures {
            rx_data: false,
            ..LinkFeatures::default()
        },
    );
    let question = query(BatmanPacketType::RouteQuestion, 11);
    assert_eq!(receive(&mut r, 2, mac(ASKED), mac(ASKER), &question), None);
    assert!(
        receive(&mut r, 0, mac(ASKED), mac(ASKER), &question).is_some(),
        "the same question on an open link is vouched for"
    );
}
