//! Ranking a next hop last while the router says data through it is not
//! arriving (design 71 §10).

use core::time::Duration;

use interfaces::frame::Mac;
use interfaces::time::Millis;

use crate::BatmanEngine;
use crate::KeepAliveStats;
use crate::NeighborStats;
use crate::OriginatorRecord;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

const DEST: u8 = 9;
const SEQNO: u32 = 10;
const NOW: Duration = Duration::from_secs(10);

type Engine = BatmanEngine<8>;

/// A path in good order that brought the newest number just now.
fn path(via: u8, tq: u8) -> NeighborStats {
    NeighborStats {
        neighbor_ident: mac(via),
        last_tq: tq,
        last_ttl: 45,
        route_status: crate::wire::ROUTE_UNSAID,
        last_seqno: SEQNO,
        last_heard: Millis::from_duration(NOW),
        interval_estimate_ms: 1_000,
    }
}

/// The same path, which has brought only the number before.
fn older(path: NeighborStats) -> NeighborStats {
    NeighborStats {
        last_seqno: SEQNO - 1,
        ..path
    }
}

/// A node holding exactly `paths` to `DEST`, its selection made.
fn node(paths: &[NeighborStats]) -> Engine {
    let mut engine: Engine = crate::two_way(BatmanEngine::new(mac(1)));
    let record = OriginatorRecord {
        last_heard: Millis::from_duration(NOW),
        neighbor_ident: mac(DEST),
        best_next_hop: None,
        max_tq: 0,
        advertised_tq: None,
        advertised_ttl: 0,
        advertised_status: 0,
        unflooded: 0,
        withheld: 0,
        last_withheld: 0,
        failing: 0,
        last_seqno: SEQNO,
        resync_watch: None,
        paths: paths.iter().cloned().collect(),
        last_echoed: 0,
        idle_rounds: crate::NEVER_USED,
        senders: 0,
    };
    engine.originator_table.insert(mac(DEST), record).unwrap();
    engine.refresh_selection(NOW, mac(DEST));
    engine
}

fn record(engine: &mut Engine) -> &mut OriginatorRecord {
    engine.originator_table.get_mut(&mac(DEST)).unwrap()
}

fn fail(engine: &mut Engine, via: u8) {
    engine.note_failing(NOW, mac(DEST), mac(via), true);
}

/// What forwarding uses, checked against what is reported.
fn next_hop(engine: &Engine) -> Option<Mac> {
    let hop = engine.next_hop(NOW, mac(DEST));
    assert_eq!(
        engine.lookup_route(mac(DEST)),
        hop,
        "cached and used differ"
    );
    hop
}

#[test]
fn a_failing_hop_loses_to_a_poorer_one() {
    let mut engine = node(&[path(2, 200), path(3, 100)]);
    assert_eq!(next_hop(&engine), Some(mac(2)));
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(3)));
    engine.note_failing(NOW, mac(DEST), mac(2), false);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

/// The TQ of a long path is 0, which is no reason to stay on a failing one.
#[test]
fn a_failing_hop_loses_to_a_long_path() {
    let long = NeighborStats {
        last_ttl: 10,
        route_status: crate::wire::ROUTE_UNSAID,
        ..path(3, 0)
    };
    let mut engine = node(&[path(2, 200), long]);
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(3)));
}

#[test]
fn a_failing_hop_beats_a_late_one() {
    let late = NeighborStats {
        last_seqno: SEQNO - 3,
        last_heard: Millis::from_duration(NOW - Duration::from_secs(3)),
        ..path(3, 250)
    };
    let mut engine = node(&[path(2, 100), late]);
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

#[test]
fn a_failing_hop_beats_one_that_missed_its_keepalives() {
    let mut engine = node(&[path(2, 200), path(3, 100)]);
    let silent = KeepAliveStats {
        last_heard: Millis::from_duration(Duration::from_secs(1)),
        interval_estimate_ms: 100,
    };
    engine.keepalive.insert(mac(3), silent).unwrap();
    assert!(engine.keepalive_missed(NOW, mac(3)));
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

/// A refusal rests on the neighbour's own count, and outlasts an alarm.
#[test]
fn a_failing_hop_beats_a_refused_one() {
    let mut engine = node(&[path(2, 200), path(3, 250)]);
    engine.set_require_proof(true);
    for via in [2, 3] {
        engine.note_proven(NOW, mac(via), 0);
    }
    engine.note_refused(NOW, mac(3), true);
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

#[test]
fn with_every_hop_failing_the_order_is_the_usual_one() {
    for order in [[2, 3], [3, 2]] {
        let mut engine = node(&[path(2, 200), path(3, 100)]);
        for via in order {
            fail(&mut engine, via);
        }
        assert_eq!(next_hop(&engine), Some(mac(2)));
    }
}

#[test]
fn a_failing_hop_is_used_when_it_is_the_only_one() {
    let mut engine = node(&[path(2, 200)]);
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

/// What this node advertises about itself is the same, so its adverts stay
/// backed off.
#[test]
fn a_verdict_does_not_reset_the_ogm_timers() {
    let mut engine = node(&[path(2, 200), path(3, 100)]);
    fail(&mut engine, 2);
    assert!(!engine.topology_changed);
}

#[test]
fn a_hop_with_no_path_is_ignored() {
    let mut engine = node(&[path(2, 200)]);
    fail(&mut engine, 3);
    engine.note_failing(NOW, mac(8), mac(2), true);
    assert_eq!(record(&mut engine).failing, 0);
    assert_eq!(engine.originator_table.len(), 1);
}

/// The verdict is about a neighbour, not a slot.
#[test]
fn a_verdict_follows_its_path_when_an_earlier_one_goes() {
    let survives = |engine: &mut Engine| {
        let record = record(engine);
        let slot = |via| {
            record
                .paths
                .iter()
                .position(|p| p.neighbor_ident == mac(via))
        };
        assert_eq!(slot(2), None);
        assert_eq!(record.failing, 1 << slot(4).unwrap());
    };
    let start = || {
        let mut engine = node(&[path(2, 50), path(3, 100), path(4, 200), path(5, 60)]);
        fail(&mut engine, 4);
        engine
    };

    let mut engine = start();
    record(&mut engine).paths[0].last_heard = Millis::from_duration(Duration::ZERO);
    record(&mut engine).paths[0].interval_estimate_ms = 100;
    engine.purge_stale(NOW);
    survives(&mut engine);

    let mut engine = start();
    engine.withdraw_echoed_path(NOW, mac(DEST), mac(2), SEQNO + 1);
    survives(&mut engine);

    let mut engine = start();
    engine.revoke_originators([mac(2)].into_iter());
    survives(&mut engine);

    let mut engine = start();
    engine.displace_weakest(NOW, mac(DEST), path(6, 150));
    survives(&mut engine);
}

/// A path that takes a failing one's slot starts clean.
#[test]
fn a_displaced_path_takes_its_verdict_with_it() {
    let mut engine = node(&[path(2, 50), path(3, 100), path(4, 200), path(5, 60)]);
    fail(&mut engine, 2);
    engine.displace_weakest(NOW, mac(DEST), path(6, 150));
    assert_eq!(record(&mut engine).paths[0].neighbor_ident, mac(6));
    assert_eq!(record(&mut engine).failing, 0);
}

/// Design 47: after the re-flood, a path that offered no more than this node
/// advertised may run back through it, failing hop or not.
#[test]
fn the_reflood_bound_still_holds() {
    let mut engine = node(&[path(2, 200), path(3, 100)]);
    record(&mut engine).advertised_tq = Some(200);
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

/// Design 71 §5. An offer of an older number may be built on the very hop that
/// is failing here, by a node that is leaving it for the same reason.
#[test]
fn a_failing_hop_is_left_only_for_an_offer_of_the_newest_number() {
    let mut engine = node(&[path(2, 200), older(path(3, 100))]);
    fail(&mut engine, 2);
    assert_eq!(next_hop(&engine), Some(mac(2)));

    // One that is failing itself but holds the number comes before it too.
    let mut engine = node(&[path(2, 200), older(path(3, 150)), path(4, 210)]);
    record(&mut engine).best_next_hop = Some(mac(2));
    fail(&mut engine, 4);
    fail(&mut engine, 2);
    assert_ne!(next_hop(&engine), Some(mac(3)));

    record(&mut engine).paths[1].last_seqno = SEQNO;
    engine.refresh_selection(NOW, mac(DEST));
    assert_eq!(next_hop(&engine), Some(mac(3)));
}

#[test]
fn an_older_offer_is_still_taken_from_a_hop_that_is_not_failing() {
    let engine = node(&[path(2, 100), older(path(3, 200))]);
    assert_eq!(next_hop(&engine), Some(mac(3)));
}
