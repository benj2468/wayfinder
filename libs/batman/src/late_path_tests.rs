//! Ranking a late path below the paths still delivering (design 34 §10).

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
/// Every path here has learned this interval, so it is overdue 1,500 ms after
/// it was last heard.
const INTERVAL_MS: u32 = 1_000;

fn at(ms: u32) -> Duration {
    Duration::from_millis(ms.into())
}

/// A path via `via`, last heard at `heard_ms` carrying `seqno`.
fn path(via: u8, tq: u8, seqno: u32, heard_ms: u32) -> NeighborStats {
    NeighborStats {
        neighbor_ident: mac(via),
        last_tq: tq,
        last_seqno: seqno,
        last_heard: Millis::from_duration(at(heard_ms)),
        interval_estimate_ms: INTERVAL_MS,
    }
}

/// A node holding exactly `paths` to `DEST`.
fn node(paths: &[NeighborStats]) -> BatmanEngine<8> {
    let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(1)));
    let record = OriginatorRecord {
        last_heard: paths[0].last_heard,
        neighbor_ident: mac(DEST),
        best_next_hop: None,
        max_tq: 0,
        advertised_tq: None,
        last_seqno: paths[0].last_seqno,
        resync_watch: None,
        paths: paths.iter().cloned().collect(),
        last_echoed: 0,
        preferred_hop: None,
    };
    engine.originator_table.insert(mac(DEST), record).unwrap();
    engine
}

fn next_hop(engine: &BatmanEngine<8>, now_ms: u32) -> Option<Mac> {
    engine.next_hop(at(now_ms), mac(DEST))
}

#[test]
fn a_path_that_missed_two_rounds_loses_to_a_live_one() {
    let engine = node(&[path(2, 200, 10, 10_000), path(3, 100, 12, 12_000)]);
    assert_eq!(next_hop(&engine, 12_000), Some(mac(3)));
    // Forwarding and the certificate-control plane rank alike.
    assert_eq!(
        engine.next_hop_unproven_ok(at(12_000), mac(DEST)),
        Some(mac(3))
    );
}

#[test]
fn a_late_path_is_still_used_when_it_is_the_only_one() {
    let engine = node(&[path(2, 200, 10, 10_000)]);
    assert_eq!(next_hop(&engine, 15_000), Some(mac(2)));
}

#[test]
fn quiet_paths_that_heard_the_same_round_keep_their_order() {
    let engine = node(&[path(2, 200, 10, 10_000), path(3, 100, 10, 10_200)]);
    assert_eq!(next_hop(&engine, 15_000), Some(mac(2)));
}

#[test]
fn one_missed_round_is_not_late() {
    let engine = node(&[path(2, 200, 10, 10_000), path(3, 100, 11, 11_000)]);
    assert_eq!(next_hop(&engine, 11_900), Some(mac(2)));
}

#[test]
fn two_behind_but_not_overdue_is_not_late() {
    let engine = node(&[path(2, 200, 10, 10_000), path(3, 100, 12, 11_500)]);
    assert_eq!(next_hop(&engine, 11_500), Some(mac(2)));
}

#[test]
fn a_copy_heard_soon_after_never_makes_a_path_late() {
    let engine = node(&[path(2, 200, 10, 10_000), path(3, 100, 12, 11_500)]);
    assert_eq!(next_hop(&engine, 13_000), Some(mac(2)));
}

#[test]
fn a_preferred_path_is_used_even_when_it_is_late() {
    let mut engine = node(&[path(2, 200, 10, 10_000), path(3, 100, 12, 12_000)]);
    assert!(engine.prefer_next_hop(at(12_000), mac(DEST), Some(mac(2))));
    assert_eq!(next_hop(&engine, 12_000), Some(mac(2)));
    engine.prefer_next_hop(at(12_000), mac(DEST), None);
    assert_eq!(next_hop(&engine, 12_000), Some(mac(3)));
}

#[test]
fn a_silent_neighbour_ranks_below_a_late_one() {
    // 2 and 3 are both late behind 4; 4 and 3 have stopped sending keep-alives.
    let mut engine = node(&[
        path(2, 100, 10, 10_000),
        path(3, 200, 10, 10_000),
        path(4, 250, 13, 13_000),
    ]);
    for silent in [3, 4] {
        let heard = KeepAliveStats {
            last_heard: Millis::from_duration(at(1_000)),
            interval_estimate_ms: 100,
        };
        engine.keepalive.insert(mac(silent), heard).unwrap();
        assert!(engine.keepalive_missed(at(13_000), mac(silent)));
    }
    assert_eq!(next_hop(&engine, 13_000), Some(mac(2)));
}

#[test]
fn hearing_a_late_path_again_wins_selection_back() {
    let live = path(3, 100, 12, 12_000);
    let engine = node(&[path(2, 200, 10, 10_000), live.clone()]);
    assert_eq!(next_hop(&engine, 12_000), Some(mac(3)));
    let engine = node(&[path(2, 200, 13, 12_500), live]);
    assert_eq!(next_hop(&engine, 12_500), Some(mac(2)));
}

#[test]
fn the_reported_next_hop_follows_a_sweep() {
    let mut engine = node(&[path(2, 200, 10, 10_000), path(3, 100, 12, 12_000)]);
    engine.purge_stale(at(12_000));
    let record = &engine.originator_table[&mac(DEST)];
    assert_eq!(record.best_next_hop, next_hop(&engine, 12_000));
    assert_eq!(record.best_next_hop, Some(mac(3)));
    assert_eq!(record.max_tq, 100);
}

#[test]
fn behind_means_behind_any_path_not_the_last_one_heard() {
    let engine = node(&[
        path(2, 200, 10, 10_000),
        path(3, 100, 12, 12_000),
        path(4, 50, 10, 12_100),
    ]);
    assert_eq!(next_hop(&engine, 12_200), Some(mac(3)));
}

#[test]
fn numbers_are_compared_across_the_wrap() {
    let old = |seqno| path(2, 200, seqno, 10_000);
    let live = |seqno| path(3, 100, seqno, 12_000);
    assert_eq!(
        next_hop(&node(&[old(u32::MAX), live(1)]), 12_000),
        Some(mac(3))
    );
    assert_eq!(
        next_hop(&node(&[old(1), live(u32::MAX)]), 12_000),
        Some(mac(2))
    );
    assert_eq!(
        next_hop(&node(&[old(u32::MAX), live(0)]), 12_000),
        Some(mac(2))
    );
}

#[test]
fn a_number_from_before_a_restart_never_makes_a_live_path_late() {
    // 3 delivers the new count and has missed a round; 2 still holds the old.
    let stale = |tq| path(2, tq, 5_000, 10_000);
    let live = path(3, 150, 4, 12_000);
    assert_eq!(
        next_hop(&node(&[stale(100), live.clone()]), 13_800),
        Some(mac(3))
    );
    assert_eq!(next_hop(&node(&[stale(200), live]), 13_800), Some(mac(2)));
}

/// 2 hears one of the originator's two interfaces, 3 hears both, and each
/// interface sends every second, so 2 sees every other number.
#[test]
fn a_path_that_hears_one_of_two_interfaces() {
    let one = |seqno, heard| path(2, 200, seqno, heard);
    let both = |seqno, heard| path(3, 100, seqno, heard);
    // One OGM missed, and the last copy that passed it came within 1.5
    // intervals: three behind, not late.
    assert_eq!(
        next_hop(&node(&[one(10, 10_000), both(13, 11_400)]), 11_900),
        Some(mac(2))
    );
    // The other interface's phase lands past 1.5 intervals: late until its
    // own next copy (§5's residual window).
    assert_eq!(
        next_hop(&node(&[one(10, 10_000), both(13, 11_600)]), 11_900),
        Some(mac(3))
    );
    assert_eq!(
        next_hop(&node(&[one(14, 12_000), both(13, 11_600)]), 12_000),
        Some(mac(2))
    );
    // A second one missed.
    assert_eq!(
        next_hop(&node(&[one(10, 10_000), both(15, 12_400)]), 12_500),
        Some(mac(3))
    );
}

#[test]
fn a_path_with_no_interval_yet_is_judged_by_the_seed() {
    let mut new = path(2, 200, 10, 10_000);
    new.interval_estimate_ms = 0;
    // The seed is `DEFAULT_OGM_INTERVAL`, one second.
    let engine = node(&[new.clone(), path(3, 100, 12, 11_400)]);
    assert_eq!(next_hop(&engine, 11_900), Some(mac(2)));
    let engine = node(&[new, path(3, 100, 12, 12_000)]);
    assert_eq!(next_hop(&engine, 12_000), Some(mac(3)));
}
