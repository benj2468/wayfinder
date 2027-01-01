//! Holding to the next hop this node last advertised (design 47 §11).

use core::time::Duration;

use interfaces::frame::Mac;
use interfaces::time::Millis;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::KeepAliveStats;
use crate::NeighborStats;
use crate::OriginatorRecord;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

const DEST: u8 = 9;
const SEQNO: u32 = 12;
const NOW: Duration = Duration::from_secs(12);

type Engine = BatmanEngine<8>;

fn path(via: u8, tq: u8, seqno: u32) -> NeighborStats {
    NeighborStats {
        neighbor_ident: mac(via),
        last_tq: tq,
        last_ttl: 0,
        route_status: crate::wire::ROUTE_UNSAID,
        last_seqno: seqno,
        last_heard: Millis::from_duration(NOW),
        interval_estimate_ms: 1_000,
    }
}

/// A node holding `paths` to `DEST`, whose newest OGM is `SEQNO`.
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
    engine
}

/// `engine` re-floods `DEST`'s OGM `seqno` with `tq`.
fn reflood(engine: &mut Engine, seqno: u32, tq: u8) {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 40,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq,
        tvlv_len: 0,
    };
    engine.note_reflooded(NOW, ogm.as_bytes());
}

/// The path via `via` now ranks at `tq`.
fn set_tq(engine: &mut Engine, via: u8, tq: u8) {
    let record = engine.originator_table.get_mut(&mac(DEST)).unwrap();
    let path = record
        .paths
        .iter_mut()
        .find(|p| p.neighbor_ident == mac(via));
    path.unwrap().last_tq = tq;
}

fn next_hop(engine: &Engine) -> Option<Mac> {
    engine.next_hop(NOW, mac(DEST))
}

/// The loop: each of three nodes advertised its own path, then heard a copy
/// that ranked above it and moved there, and nobody was told.
#[test]
fn a_neighbour_that_offered_no_more_than_we_advertised_is_not_taken() {
    let mut engine = node(&[path(2, 100, SEQNO), path(3, 90, SEQNO)]);
    reflood(&mut engine, SEQNO, 100);
    set_tq(&mut engine, 2, 50);
    assert_eq!(
        next_hop(&engine),
        Some(mac(2)),
        "3 offered 100, so its route may be ours"
    );
}

#[test]
fn a_neighbour_that_offered_more_than_we_advertised_is_taken() {
    let mut engine = node(&[path(2, 100, SEQNO), path(3, 91, SEQNO)]);
    reflood(&mut engine, SEQNO, 100);
    set_tq(&mut engine, 2, 50);
    assert_eq!(next_hop(&engine), Some(mac(3)), "3 offered 101");
}

#[test]
fn an_older_copy_does_not_say_what_its_sender_offers_now() {
    let mut engine = node(&[path(2, 100, SEQNO), path(3, 90, SEQNO - 1)]);
    reflood(&mut engine, SEQNO, 60);
    set_tq(&mut engine, 2, 50);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

#[test]
fn before_a_reflood_the_best_path_is_free_to_change() {
    let mut engine = node(&[path(2, 100, SEQNO), path(3, 90, SEQNO)]);
    engine.refresh_selection(NOW, mac(DEST));
    set_tq(&mut engine, 2, 50);
    assert_eq!(next_hop(&engine), Some(mac(3)));
}

/// Loop-free is not worth a black hole: design 47 measured that.
#[test]
fn an_unusable_next_hop_is_left_for_whatever_is_best() {
    let mut engine = node(&[path(2, 100, SEQNO), path(3, 40, SEQNO)]);
    reflood(&mut engine, SEQNO, 100);
    let silent = KeepAliveStats {
        last_heard: Millis::from_duration(Duration::ZERO),
        interval_estimate_ms: 100,
    };
    let _ = engine.keepalive.insert(mac(2), silent);
    assert_eq!(next_hop(&engine), Some(mac(3)));
}

#[test]
fn a_reflood_of_another_number_changes_nothing() {
    let mut engine = node(&[path(2, 100, SEQNO), path(3, 90, SEQNO)]);
    reflood(&mut engine, SEQNO - 1, 100);
    set_tq(&mut engine, 2, 50);
    assert_eq!(next_hop(&engine), Some(mac(3)));
}

/// One re-flood per interface, each written when it leaves. Neighbours on the
/// first still hold what it said.
#[test]
fn a_second_interfaces_lower_tq_does_not_loosen_the_first() {
    let mut engine = node(&[path(2, 100, SEQNO), path(3, 90, SEQNO)]);
    reflood(&mut engine, SEQNO, 100);
    reflood(&mut engine, SEQNO, 60);
    set_tq(&mut engine, 2, 50);
    assert_eq!(next_hop(&engine), Some(mac(2)));
}

/// Far from an originator every path can rank at zero, and a tie decided by
/// table order points nodes at each other.
#[test]
fn a_tie_keeps_the_next_hop() {
    let mut engine = node(&[path(2, 5, SEQNO), path(3, 0, SEQNO)]);
    engine.refresh_selection(NOW, mac(DEST));
    set_tq(&mut engine, 2, 0);
    assert_eq!(next_hop(&engine), Some(mac(2)));
    engine.refresh_selection(NOW, mac(DEST));
    assert_eq!(next_hop(&engine), Some(mac(2)));
}
