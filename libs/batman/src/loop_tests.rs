//! A relay that meets its own packet again ends the loop (wf-f4yk, wf-laeb).

use core::time::Duration;

use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use interfaces::time::Millis;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::NeighborStats;
use crate::OriginatorRecord;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::BatmanUnicastPacket;
use crate::wire::ETH_P_BATMAN;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

const DEST: u8 = 9;
/// The neighbour a packet comes from first, and the one a loop brings it
/// back by.
const SOURCE: u8 = 7;
const RETURNS: u8 = 6;
const SEQNO: u32 = 12;
const NOW: Duration = Duration::from_secs(12);

type Engine = BatmanEngine<8>;

/// A relay with a path to `DEST` through each `(neighbour, TQ)`.
fn relay(paths: &[(u8, u8)]) -> Engine {
    let mut engine: Engine = crate::two_way(BatmanEngine::new(mac(1)));
    let record = OriginatorRecord {
        last_heard: Millis::from_duration(NOW),
        neighbor_ident: mac(DEST),
        best_next_hop: None,
        max_tq: 0,
        advertised_tq: None,
        advertised_ttl: 0,
        advertised_status: 0,
        last_seqno: SEQNO,
        resync_watch: None,
        paths: paths
            .iter()
            .map(|&(via, tq)| NeighborStats {
                neighbor_ident: mac(via),
                last_tq: tq,
                last_ttl: 45,
                route_status: crate::wire::ROUTE_UNSAID,
                last_seqno: SEQNO,
                last_heard: Millis::from_duration(NOW),
                interval_estimate_ms: 1_000,
            })
            .collect(),
        last_echoed: 0,
        withheld: 0,
        unflooded: 0,
        last_withheld: 0,
        failing: 0,
        idle_rounds: crate::NEVER_USED,
        senders: 0,
    };
    engine.originator_table.insert(mac(DEST), record).unwrap();
    engine
}

/// Hand `engine` a unicast for `DEST` carrying `body`, and return the
/// neighbour it relays it to, if any.
fn relayed_to(engine: &mut Engine, from: u8, ttl: u8, body: &[u8]) -> Option<Mac> {
    relayed_to_at(NOW, engine, from, ttl, body)
}

/// [`relayed_to`] at `now`.
fn relayed_to_at(
    now: Duration,
    engine: &mut Engine,
    from: u8,
    ttl: u8,
    body: &[u8],
) -> Option<Mac> {
    let header = BatmanUnicastPacket {
        packet_type: BatmanPacketType::Unicast.as_u8(),
        version: BATMAN_VERSION,
        ttl,
        dest: mac(DEST),
    };
    let mut bytes = Vec::new();
    bytes.extend_from_slice(mac(1).as_bytes());
    bytes.extend_from_slice(mac(from).as_bytes());
    bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend_from_slice(body);
    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
    let mut buf = [0u8; 256];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    engine.handle_rx(now, frame, None, &mut reply, &mut ());
    (reply.protocol == ETH_P_BATMAN).then_some(reply.dst)
}

/// `engine` hears `DEST`'s OGM `seqno` from neighbour `via`.
fn hear_ogm(engine: &mut Engine, via: u8, seqno: u32, tq: u8) {
    hear_ogm_at(NOW, engine, via, seqno, tq);
}

/// [`hear_ogm`] at `now`.
fn hear_ogm_at(now: Duration, engine: &mut Engine, via: u8, seqno: u32, tq: u8) {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 45,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq,
        tvlv_len: 0,
    };
    let mut bytes = Vec::new();
    bytes.extend_from_slice(mac(0xff).as_bytes());
    bytes.extend_from_slice(mac(via).as_bytes());
    bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    bytes.extend_from_slice(ogm.as_bytes());
    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
    let mut buf = [0u8; 256];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    engine.handle_rx(now, frame, None, &mut reply, &mut ());
}

#[test]
fn a_packet_that_comes_round_again_leaves_by_another_path() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    assert_eq!(relayed_to(&mut engine, SOURCE, 40, b"a"), Some(mac(2)));
    assert_eq!(relayed_to(&mut engine, RETURNS, 37, b"a"), Some(mac(3)));
    assert_eq!(engine.loops_met(), 1);
}

#[test]
fn the_traffic_behind_it_takes_the_other_path_too() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    relayed_to(&mut engine, RETURNS, 37, b"a");
    assert_eq!(relayed_to(&mut engine, SOURCE, 40, b"b"), Some(mac(3)));
    assert_eq!(engine.next_hop(NOW, mac(DEST)), Some(mac(3)));
}

/// Until its next OGM only: that one describes the route as it is now.
#[test]
fn the_looping_path_is_back_with_its_next_ogm() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    relayed_to(&mut engine, RETURNS, 37, b"a");
    hear_ogm(&mut engine, 2, SEQNO + 1, 210);
    assert_eq!(engine.next_hop(NOW, mac(DEST)), Some(mac(2)));
}

/// The bound design 47 puts on moving must not hold a node in the loop.
#[test]
fn a_next_hop_this_node_has_advertised_is_left_as_well() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    let record = engine.originator_table.get_mut(&mac(DEST)).unwrap();
    record.best_next_hop = Some(mac(2));
    record.advertised_tq = Some(200);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    assert_eq!(relayed_to(&mut engine, RETURNS, 37, b"a"), Some(mac(3)));
}

/// Two passes at most, so a loop costs a few hops and not the whole TTL.
#[test]
fn a_packet_that_comes_round_twice_is_dropped() {
    let mut engine = relay(&[(2, 200), (3, 100), (4, 50)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    relayed_to(&mut engine, RETURNS, 37, b"a");
    assert_eq!(relayed_to(&mut engine, RETURNS, 34, b"a"), None);
}

#[test]
fn with_no_other_path_the_packet_is_dropped_and_the_route_kept() {
    let mut engine = relay(&[(2, 200)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    assert_eq!(relayed_to(&mut engine, RETURNS, 37, b"a"), None);
    assert_eq!(relayed_to(&mut engine, SOURCE, 40, b"b"), Some(mac(2)));
}

/// An application may send the same bytes again and again. They arrive with
/// the TTL they had, or one or two less when the way here got longer.
#[test]
fn a_repeated_payload_is_not_a_loop() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    for ttl in [40, 40, 39, 40, 38] {
        assert_eq!(relayed_to(&mut engine, SOURCE, ttl, b"a"), Some(mac(2)));
    }
    assert_eq!(engine.loops_met(), 0);
}

#[test]
fn packets_that_differ_are_not_a_loop() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    assert_eq!(relayed_to(&mut engine, SOURCE, 30, b"b"), Some(mac(2)));
    assert_eq!(relayed_to(&mut engine, SOURCE, 20, b"aa"), Some(mac(2)));
}

/// An application that sends the same bytes on a route that has just grown by
/// three hops loses one packet, not all of them.
#[test]
fn a_route_that_grew_costs_a_repeated_payload_one_packet() {
    let mut engine = relay(&[(2, 200)]);
    assert_eq!(relayed_to(&mut engine, SOURCE, 40, b"a"), Some(mac(2)));
    assert_eq!(relayed_to(&mut engine, SOURCE, 37, b"a"), None);
    for _ in 0..3 {
        assert_eq!(relayed_to(&mut engine, SOURCE, 37, b"a"), Some(mac(2)));
    }
    assert_eq!(engine.loops_met(), 1);
}

/// The same when it grows twice, on a relay with another path.
#[test]
fn a_route_that_grew_twice_costs_a_repeated_payload_one_packet() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    assert_eq!(relayed_to(&mut engine, SOURCE, 37, b"a"), Some(mac(3)));
    assert_eq!(relayed_to(&mut engine, SOURCE, 34, b"a"), None);
    for _ in 0..3 {
        assert_eq!(relayed_to(&mut engine, SOURCE, 34, b"a"), Some(mac(3)));
    }
}

/// In a real loop each new copy starts at the TTL its source gave it, so the
/// one before it being dropped lower down hides nothing.
#[test]
fn a_repeated_payload_in_a_loop_is_still_caught() {
    let mut engine = relay(&[(2, 200)]);
    for _ in 0..3 {
        assert_eq!(relayed_to(&mut engine, SOURCE, 40, b"a"), Some(mac(2)));
        assert_eq!(relayed_to(&mut engine, RETURNS, 37, b"a"), None);
    }
}

/// A path whose packets come back is not offered to the neighbours: the
/// re-flood that was held for it stays home.
#[test]
fn a_held_reflood_does_not_offer_a_looping_path() {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 44,
        flags: 0,
        seqno: SEQNO.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq: 190,
        tvlv_len: 0,
    };
    let mut out = [0u8; 256];
    let mut engine = relay(&[(2, 200)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    assert!(
        engine
            .refresh_reflood(NOW, ogm.as_bytes(), &mut out)
            .is_some()
    );
    relayed_to(&mut engine, RETURNS, 37, b"a");
    assert!(
        engine
            .refresh_reflood(NOW, ogm.as_bytes(), &mut out)
            .is_none()
    );
}

/// A packet handed to its own destination stops there, so one that seems to
/// come back is a repeat or an attack, and the direct link stays in use.
#[test]
fn a_direct_link_is_never_taken_for_a_loop() {
    let mut engine = relay(&[(DEST, 250), (3, 20)]);
    for ttl in [40, 37, 34, 31] {
        assert_eq!(relayed_to(&mut engine, SOURCE, ttl, b"a"), Some(mac(DEST)));
    }
    assert_eq!(engine.next_hop(NOW, mac(DEST)), Some(mac(DEST)));
    assert_eq!(engine.loops_met(), 0);
}

/// A packet sent before the next hop's newest OGM says nothing about what that
/// OGM offers, so its return does not cost the path the news it just brought.
#[test]
fn a_packet_older_than_the_newest_ogm_does_not_condemn_the_path() {
    let after = |ms| NOW + Duration::from_millis(ms);
    let mut engine = relay(&[(2, 200), (3, 100)]);
    relayed_to(&mut engine, SOURCE, 40, b"a");
    hear_ogm_at(after(10), &mut engine, 2, SEQNO + 1, 210);
    let back = relayed_to_at(after(20), &mut engine, RETURNS, 37, b"a");
    assert_eq!(back, Some(mac(2)), "it goes on by the route as it is now");

    // Sent after that OGM, it does say something when it comes back again.
    let again = relayed_to_at(after(30), &mut engine, RETURNS, 34, b"a");
    assert_eq!(again, Some(mac(3)));
}

/// A neighbour this node sends no data to is no way out of a loop: nothing
/// would reach it, and the looping path may be good again with its next OGM.
#[test]
fn a_neighbour_that_gets_no_data_does_not_win_over_a_looping_path() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    engine.set_require_proof(true);
    engine.note_proven(NOW, mac(2), 0);
    engine.note_proven(NOW, mac(3), 1);
    engine.set_sends_data(1, false);
    assert_eq!(relayed_to(&mut engine, SOURCE, 40, b"a"), Some(mac(2)));
    assert_eq!(relayed_to(&mut engine, RETURNS, 37, b"a"), None);
    assert_eq!(engine.next_hop(NOW, mac(DEST)), Some(mac(2)));
}

/// A late path is a way out of a loop. The one that went round is known to be
/// wrong, and the late one is only old.
#[test]
fn a_late_path_wins_over_a_looping_one() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    let after = NOW + Duration::from_secs(3);
    let record = engine.originator_table.get_mut(&mac(DEST)).unwrap();
    record.last_seqno = SEQNO + 3;
    record.paths[0].last_seqno = SEQNO + 3;
    record.paths[0].last_heard = Millis::from_duration(after);
    let mut pass = |from, ttl| relayed_to_at(after, &mut engine, from, ttl, b"a");
    assert_eq!(pass(SOURCE, 40), Some(mac(2)));
    assert_eq!(pass(RETURNS, 37), Some(mac(3)));
}

/// A member that swallows data can make the honest path look like a loop. That
/// must not win it the route back once it is refused (design 36 §11.1).
#[test]
fn a_refused_neighbour_does_not_win_over_a_looping_path() {
    let mut engine = relay(&[(2, 100), (3, 200)]);
    engine.set_require_proof(true);
    engine.note_proven(NOW, mac(2), 0);
    engine.note_proven(NOW, mac(3), 0);
    engine.note_refused(NOW, mac(3), true);
    assert_eq!(relayed_to(&mut engine, SOURCE, 40, b"a"), Some(mac(2)));
    assert_eq!(relayed_to(&mut engine, RETURNS, 37, b"a"), None);
    assert_eq!(engine.loops_met(), 1);
    assert_eq!(engine.next_hop(NOW, mac(DEST)), Some(mac(2)));
}

/// The log is a fixed size: an older packet is forgotten, and goes on as it
/// did before there was one.
#[test]
fn only_the_newest_packets_are_remembered() {
    let mut engine = relay(&[(2, 200), (3, 100)]);
    relayed_to(&mut engine, SOURCE, 40, b"old");
    for n in 0..crate::relay_log::REMEMBERED as u8 {
        relayed_to(&mut engine, SOURCE, 40, &[n]);
    }
    assert_eq!(relayed_to(&mut engine, RETURNS, 37, b"old"), Some(mac(2)));
    assert_eq!(relayed_to(&mut engine, RETURNS, 37, &[5]), Some(mac(3)));
}
