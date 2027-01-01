//! Which four paths a full originator record keeps (design 43 §10).

use core::time::Duration;

use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use interfaces::time::Millis;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::HOP_PENALTY;
use crate::NeighborStats;
use crate::OriginatorRecord;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::ETH_P_BATMAN;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

const DEST: u8 = 9;
/// The neighbour that holds no path yet.
const NEW: u8 = 6;
/// When every path of [`full`] was last heard, and the number it carried.
const HEARD_MS: u32 = 10_000;
const SEQNO: u32 = 10;

fn at(ms: u32) -> Duration {
    Duration::from_millis(ms.into())
}

fn path(via: u8, tq: u8, seqno: u32, heard_ms: u32) -> NeighborStats {
    NeighborStats {
        neighbor_ident: mac(via),
        last_tq: tq,
        last_ttl: 0,
        route_status: crate::wire::ROUTE_UNSAID,
        last_seqno: seqno,
        last_heard: Millis::from_duration(at(heard_ms)),
        interval_estimate_ms: 1_000,
    }
}

/// A node holding `paths` to `DEST`, with its next hop selected.
fn holding(mut engine: BatmanEngine<8>, paths: &[NeighborStats]) -> BatmanEngine<8> {
    let record = OriginatorRecord {
        last_heard: Millis::from_duration(at(HEARD_MS)),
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
        last_seqno: paths.iter().map(|p| p.last_seqno).max().unwrap(),
        resync_watch: None,
        paths: paths.iter().cloned().collect(),
        last_echoed: 0,
        idle_rounds: crate::NEVER_USED,
        senders: 0,
    };
    engine.originator_table.insert(mac(DEST), record).unwrap();
    engine.refresh_selection(at(HEARD_MS), mac(DEST));
    engine
}

fn two_way() -> BatmanEngine<8> {
    crate::two_way(BatmanEngine::new(mac(1)))
}

/// Four fresh paths, via 2 (the one in use) to 5 (the weakest).
fn full_paths() -> [NeighborStats; 4] {
    [
        path(2, 200, SEQNO, HEARD_MS),
        path(3, 150, SEQNO, HEARD_MS),
        path(4, 120, SEQNO, HEARD_MS),
        path(5, 100, SEQNO, HEARD_MS),
    ]
}

/// `DEST`'s OGM `seqno` arrives from `via`, worth `tq` as a path here.
fn hear(engine: &mut BatmanEngine<8>, now_ms: u32, via: u8, tq: u8, seqno: u32) {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq: tq + HOP_PENALTY,
        tvlv_len: 0,
    };
    let mut frame = Vec::new();
    frame.extend_from_slice(Mac::BROADCAST.as_bytes());
    frame.extend_from_slice(mac(via).as_bytes());
    frame.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    frame.extend_from_slice(ogm.as_bytes());
    let mut buf = [0u8; 256];
    engine.handle_rx(
        at(now_ms),
        LinkFrame::ref_from_prefix(&frame).unwrap().0,
        None,
        &mut LinkFrameDataMut::from(&mut buf[..]),
        &mut (),
    );
}

/// The neighbours `DEST`'s record holds a path via, sorted.
fn held(engine: &BatmanEngine<8>) -> Vec<Mac> {
    let mut via: Vec<Mac> = engine.originator_table[&mac(DEST)]
        .paths
        .iter()
        .map(|p| p.neighbor_ident)
        .collect();
    via.sort();
    via
}

fn macs(via: &[u8]) -> Vec<Mac> {
    via.iter().copied().map(mac).collect()
}

fn next_hop(engine: &BatmanEngine<8>, now_ms: u32) -> Option<Mac> {
    engine.next_hop(at(now_ms), mac(DEST))
}

#[test]
fn a_better_path_takes_the_weakest_slot() {
    let mut engine = holding(two_way(), &full_paths());
    hear(&mut engine, HEARD_MS + 100, NEW, 130, SEQNO);

    assert_eq!(held(&engine), macs(&[2, 3, 4, NEW]));
    assert_eq!(next_hop(&engine, HEARD_MS + 100), Some(mac(2)));
    assert_eq!(engine.path_displacements(), 1);
}

#[test]
fn a_path_no_better_than_the_weakest_is_refused() {
    for tq in [100, 90] {
        let mut engine = holding(two_way(), &full_paths());
        hear(&mut engine, HEARD_MS + 100, NEW, tq, SEQNO);
        assert_eq!(held(&engine), macs(&[2, 3, 4, 5]), "tq {tq}");
        assert_eq!(engine.path_displacements(), 0);
    }
}

#[test]
fn the_path_in_use_keeps_its_slot() {
    // Even from a path that outranks all four, which is then selected.
    let mut engine = holding(two_way(), &full_paths());
    hear(&mut engine, HEARD_MS + 100, NEW, 240, SEQNO);
    assert_eq!(held(&engine), macs(&[2, 3, 4, NEW]));
    assert_eq!(next_hop(&engine, HEARD_MS + 100), Some(mac(NEW)));

    // And when it ties with the weakest.
    let tied = [2, 3, 4, 5].map(|via| path(via, 100, SEQNO, HEARD_MS));
    let mut engine = holding(two_way(), &tied);
    let in_use = next_hop(&engine, HEARD_MS).unwrap();
    hear(&mut engine, HEARD_MS + 100, NEW, 110, SEQNO);
    assert_eq!(engine.path_displacements(), 1);
    assert!(held(&engine).contains(&in_use));
}

#[test]
fn an_aged_out_path_gives_way_to_any_other() {
    let mut paths = full_paths();
    paths[1].last_heard = Millis::from_duration(at(1_000));
    paths[1].interval_estimate_ms = 100;
    let mut engine = holding(two_way(), &paths);
    hear(&mut engine, HEARD_MS + 100, NEW, 10, SEQNO);
    assert_eq!(held(&engine), macs(&[2, 4, 5, NEW]));
}

/// The held path that forwarding had been using ages out between two OGMs. The
/// cached next hop still names it, but it is not the path in use any more.
#[test]
fn a_cached_next_hop_that_aged_out_does_not_keep_its_slot() {
    let mut paths = full_paths();
    paths[0].last_heard = Millis::from_duration(at(HEARD_MS - 5_000));
    paths[0].interval_estimate_ms = 100;
    let mut engine = holding(two_way(), &paths);
    let record = engine.originator_table.get_mut(&mac(DEST)).unwrap();
    record.best_next_hop = Some(mac(2));
    hear(&mut engine, HEARD_MS + 100, NEW, 10, SEQNO);
    assert_eq!(held(&engine), macs(&[3, 4, 5, NEW]));
}

/// The newcomer ranks as it would with a fifth slot, so a path that missed the
/// rounds it brings is late beside it.
#[test]
fn a_path_that_missed_the_newcomers_rounds_loses_its_slot() {
    let mut engine = holding(two_way(), &full_paths());
    hear(&mut engine, HEARD_MS + 2_000, NEW, 50, SEQNO + 2);
    assert_eq!(held(&engine), macs(&[2, 3, 4, NEW]));
    assert_eq!(next_hop(&engine, HEARD_MS + 2_000), Some(mac(NEW)));
}

#[test]
fn an_unproven_path_never_takes_a_proven_ones_slot() {
    let proven_through = |last: u8| {
        let mut engine = two_way();
        engine.set_require_proof(true);
        for via in 2..=last {
            engine.note_proven(at(HEARD_MS), mac(via), 0);
        }
        holding(engine, &full_paths())
    };
    let mut engine = proven_through(5);
    hear(&mut engine, HEARD_MS + 100, NEW, 240, SEQNO);
    assert_eq!(held(&engine), macs(&[2, 3, 4, 5]));

    // It can take one that is unproven too, by rank.
    let mut engine = proven_through(3);
    hear(&mut engine, HEARD_MS + 100, NEW, 110, SEQNO);
    assert_eq!(held(&engine), macs(&[2, 3, 4, NEW]));

    // With no usable path at all, every slot is open.
    let mut engine = proven_through(1);
    assert_eq!(next_hop(&engine, HEARD_MS), None);
    hear(&mut engine, HEARD_MS + 100, NEW, 110, SEQNO);
    assert_eq!(held(&engine), macs(&[2, 3, 4, NEW]));
}

#[test]
fn a_neighbour_that_never_echoed_us_takes_no_verified_ones_slot() {
    let mut engine = holding(BatmanEngine::new(mac(1)), &full_paths());
    for via in 2..=5 {
        engine.note_exempt(mac(via), 0);
    }
    hear(&mut engine, HEARD_MS + 100, NEW, 240, SEQNO);
    assert_eq!(held(&engine), macs(&[2, 3, 4, 5]));
}

#[test]
fn a_displaced_path_comes_back_as_a_new_one() {
    let mut engine = holding(two_way(), &full_paths());
    hear(&mut engine, HEARD_MS + 100, NEW, 130, SEQNO);
    hear(&mut engine, HEARD_MS + 200, 5, 140, SEQNO + 1);
    assert_eq!(held(&engine), macs(&[2, 3, 5, NEW]));
    let record = &engine.originator_table[&mac(DEST)];
    let back = record.paths.iter().find(|p| p.neighbor_ident == mac(5));
    assert_eq!(back.unwrap().interval_estimate_ms, 0);
    assert_eq!(engine.path_displacements(), 2);
}

/// An OGM behind the newest teaches a path into a free slot (#164), but takes
/// no slot from a path already held: a recording of one could otherwise push
/// out live backups.
#[test]
fn an_old_ogm_displaces_nothing() {
    let mut engine = holding(two_way(), &full_paths());
    hear(&mut engine, HEARD_MS + 100, NEW, 240, SEQNO - 1);
    assert_eq!(held(&engine), macs(&[2, 3, 4, 5]));
    assert_eq!(engine.path_displacements(), 0);

    let mut engine = holding(two_way(), &full_paths()[..3]);
    hear(&mut engine, HEARD_MS + 100, NEW, 240, SEQNO - 1);
    assert_eq!(held(&engine), macs(&[2, 3, 4, NEW]));
    assert_eq!(engine.path_displacements(), 0);
}

/// On an authenticated mesh a neighbour is reached where it proved itself. One
/// that did so on a link this node sends no data on ranks last, but is still
/// the next hop when nothing else is left.
#[test]
fn a_hop_proven_where_no_data_is_sent_ranks_last() {
    let mut engine = BatmanEngine::new(mac(1));
    engine.set_require_proof(true);
    engine.note_proven(at(HEARD_MS), mac(2), 0);
    engine.note_proven(at(HEARD_MS), mac(3), 1);
    let mut engine = holding(engine, &full_paths());
    assert_eq!(next_hop(&engine, HEARD_MS), Some(mac(2)));

    engine.set_sends_data(0, false);
    assert_eq!(next_hop(&engine, HEARD_MS), Some(mac(3)));
    engine.set_sends_data(1, false);
    assert_eq!(next_hop(&engine, HEARD_MS), Some(mac(2)));
    engine.set_sends_data(0, true);
    engine.set_sends_data(1, true);
    assert_eq!(next_hop(&engine, HEARD_MS), Some(mac(2)));
}
