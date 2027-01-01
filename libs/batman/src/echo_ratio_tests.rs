//! Ranking a path by how many of our emissions its neighbour echoes (design 41
//! §10).

use core::time::Duration;

use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use interfaces::time::Millis;
use zerocopy::FromBytes;

use crate::BatmanEngine;
use crate::KeepAliveStats;
use crate::MAX_MISSED_ECHOES;
use crate::NeighborStats;
use crate::OriginatorRecord;
use crate::symmetry::LinkSymmetry;
use crate::wire::BATMAN_VERSION;
use crate::wire::ETH_P_BATMAN;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

// ---- the evidence itself ----

/// Our emissions and one neighbour's echoes of them, on two interfaces.
struct Links {
    symmetry: LinkSymmetry<4, 2>,
    seqno: u32,
}

const NEIGHBOR: u8 = 2;

impl Links {
    fn new() -> Self {
        Self {
            symmetry: LinkSymmetry::new(),
            seqno: 0,
        }
    }

    /// Emit on `iface`; returns the number sent.
    fn emit(&mut self, iface: usize) -> u32 {
        self.seqno += 1;
        self.symmetry.emitted(iface, self.seqno);
        self.seqno
    }

    fn echo(&mut self, seqno: u32) {
        self.symmetry.echo(mac(NEIGHBOR), seqno, |_| true);
    }

    /// `n` emissions on `iface`, all of them echoed or none.
    fn round(&mut self, iface: usize, n: usize, echoed: bool) {
        for _ in 0..n {
            let seqno = self.emit(iface);
            if echoed {
                self.echo(seqno);
            }
        }
    }

    fn ratio(&self) -> Option<(u8, u8)> {
        self.symmetry.echo_ratio(mac(NEIGHBOR))
    }

    fn verified(&self) -> u16 {
        self.symmetry.verified_mask(mac(NEIGHBOR))
    }
}

#[test]
fn a_neighbour_that_echoes_everything_has_a_full_ratio() {
    let mut l = Links::new();
    assert_eq!(l.ratio(), None, "unknown is not bad");
    l.round(0, 1, true);
    assert_eq!(l.ratio(), Some((1, 1)));
    l.round(0, 40, true);
    assert_eq!(l.ratio(), Some((16, 16)));
}

#[test]
fn a_neighbour_that_echoes_every_other_emission_has_half() {
    let mut l = Links::new();
    for _ in 0..20 {
        l.round(0, 1, false);
        l.round(0, 1, true);
    }
    assert_eq!(l.ratio(), Some((8, 16)));
}

#[test]
fn the_newest_emission_counts_only_once_echoed() {
    let mut l = Links::new();
    l.round(0, 16, true);
    let newest = l.emit(0);
    assert_eq!(l.ratio(), Some((15, 15)));
    l.echo(newest);
    assert_eq!(l.ratio(), Some((16, 16)));
}

#[test]
fn a_first_echo_counts_only_itself() {
    let mut l = Links::new();
    l.round(0, 9, false);
    let heard = l.emit(0);
    l.round(0, 3, false);
    l.echo(heard);
    // Thirteen emissions, the newest not counted: one heard by luck is no
    // evidence for the others.
    assert_eq!(l.ratio(), Some((1, 12)));
    // `heard` is three back; it leaves the window with the thirteenth more.
    l.round(0, MAX_MISSED_ECHOES - 4, false);
    assert_eq!(l.verified(), 1);
    l.round(0, 1, false);
    assert_eq!(l.verified(), 0);
}

#[test]
fn old_echoes_shift_out_of_the_window() {
    let mut l = Links::new();
    l.round(0, 16, true);
    l.round(0, 5, false);
    l.round(0, 1, true);
    assert_eq!(l.ratio(), Some((11, 16)));
    // A gap longer than the window leaves nothing but the new echo.
    l.round(0, 20, false);
    l.round(0, 1, true);
    assert_eq!(l.ratio(), Some((1, 16)));
}

#[test]
fn the_emission_counter_wraps() {
    let mut l = Links::new();
    l.round(0, usize::from(u16::MAX) - 3, true);
    for _ in 0..8 {
        l.round(0, 1, false);
        l.round(0, 1, true);
    }
    assert_eq!(l.ratio(), Some((8, 16)));
}

#[test]
fn a_silent_neighbour_is_not_verified_again_by_a_wrap() {
    let silent = usize::from(u16::MAX) + 1;
    let mut l = Links::new();
    l.round(0, 16, true);
    for _ in 0..silent / 8 {
        l.round(0, 8, false);
        l.symmetry.realign();
    }
    assert_eq!(l.verified(), 0);
    assert_eq!(l.ratio(), Some((0, 15)));

    // The sweep is what prevents it: without one the old bits come back.
    let mut unswept = Links::new();
    unswept.round(0, 16, true);
    unswept.round(0, silent, false);
    assert_eq!(unswept.verified(), 1);
}

#[test]
fn a_neighbour_that_lapses_earns_its_ratio_back() {
    let mut l = Links::new();
    l.round(0, 16, true);
    l.round(0, 16, false);
    l.symmetry.realign();
    assert_eq!(l.verified(), 0);
    for k in 1..=16 {
        l.round(0, 1, true);
        assert_eq!(l.ratio(), Some((k, 16)));
        assert_eq!(l.verified(), 1);
    }
}

#[test]
fn an_echo_from_before_the_window_changes_nothing() {
    let mut l = Links::new();
    let old = l.emit(0);
    l.round(0, 15, true);
    l.round(0, 1, false);
    let before = l.ratio();
    l.echo(old);
    assert_eq!(l.ratio(), before);
}

#[test]
fn a_late_echo_marks_its_own_emission() {
    let mut l = Links::new();
    l.round(0, 1, true);
    let late = l.emit(0);
    l.round(0, 2, true);
    assert_eq!(l.ratio(), Some((3, 4)));
    l.echo(late);
    assert_eq!(l.ratio(), Some((4, 4)));
}

#[test]
fn the_best_interface_decides() {
    let mut l = Links::new();
    for _ in 0..16 {
        l.round(0, 1, true);
        l.round(1, 1, false);
        l.round(1, 1, true);
    }
    assert_eq!(l.ratio(), Some((16, 16)));
}

#[test]
fn an_exempt_interface_has_no_ratio() {
    let mut l = Links::new();
    l.symmetry.exempt(mac(NEIGHBOR), 1, |_| true);
    assert_eq!(l.verified(), 0b10);
    assert_eq!(l.ratio(), None);
}

// ---- what selection does with it ----

const DEST: u8 = 9;

fn at(ms: u32) -> Duration {
    Duration::from_millis(ms.into())
}

/// Where an OGM's TTL and TQ sit on the wire.
const OGM_TTL: usize = 2;
const OGM_TQ: usize = 15;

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

type Engine = BatmanEngine<8>;

/// A node holding `paths` to `DEST`, that has sent sixteen OGMs. Neighbour `n`
/// echoed the oldest `echoed` of them, for each `(n, echoed)` in `heard`.
fn node(paths: &[NeighborStats], heard: &[(u8, u32)]) -> Engine {
    let mut engine = Engine::new(mac(1));
    let record = OriginatorRecord {
        last_heard: paths[0].last_heard,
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
        last_seqno: paths[0].last_seqno,
        resync_watch: None,
        paths: paths.iter().cloned().collect(),
        last_echoed: 0,
        idle_rounds: crate::NEVER_USED,
        senders: 0,
    };
    engine.originator_table.insert(mac(DEST), record).unwrap();
    for _ in 0..16 {
        emit(&mut engine);
        let seqno = engine.sequence_number;
        for (neighbor, echoed) in heard {
            if seqno <= *echoed {
                engine.note_echo(at(0), mac(*neighbor), seqno);
            }
        }
    }
    engine
}

fn emit(engine: &mut Engine) {
    let mut tx = [0u8; 256];
    engine.produce_periodic_broadcast(at(0), &mut tx).unwrap();
    engine.on_interface_emitted(0, at(0));
}

fn next_hop(engine: &Engine, now_ms: u32) -> Option<Mac> {
    engine.next_hop(at(now_ms), mac(DEST))
}

/// What the node reports for `DEST` once a sweep has refreshed it.
fn reported(engine: &mut Engine, now_ms: u32) -> (Option<Mac>, u8) {
    engine.purge_stale(at(now_ms));
    let record = &engine.originator_table[&mac(DEST)];
    (record.best_next_hop, record.max_tq)
}

#[test]
fn a_path_through_a_neighbour_that_misses_us_loses_a_tie() {
    // 2 comes last, so it wins the tie on TQ alone.
    let paths = [path(3, 200, 10, 10_000), path(2, 200, 10, 10_000)];
    let engine = node(&paths, &[(2, 16), (3, 16)]);
    assert_eq!(next_hop(&engine, 10_100), Some(mac(2)));
    let mut engine = node(&paths, &[(2, 4), (3, 16)]);
    assert_eq!(next_hop(&engine, 10_100), Some(mac(3)));
    // Its TQ stays frozen and its ratio keeps falling.
    for _ in 0..4 {
        emit(&mut engine);
        let seqno = engine.sequence_number;
        engine.note_echo(at(10_100), mac(3), seqno);
        assert_eq!(next_hop(&engine, 10_200), Some(mac(3)));
    }
}

#[test]
fn a_clean_neighbour_ranks_at_its_own_tq() {
    let mut engine = node(&[path(2, 201, 10, 10_000)], &[(2, 16)]);
    assert_eq!(engine.echo_ratio(mac(2)), Some((16, 16)));
    assert_eq!(reported(&mut engine, 10_100), (Some(mac(2)), 201));
}

#[test]
fn a_lossy_path_is_still_used_when_it_is_the_only_one() {
    let mut engine = node(&[path(2, 200, 10, 10_000)], &[(2, 4)]);
    // Four of fifteen (the newest is not counted) is a one-way 0.516, held as
    // 132/256.
    assert_eq!(engine.echo_ratio(mac(2)), Some((4, 15)));
    assert_eq!(reported(&mut engine, 10_100), (Some(mac(2)), 103));
}

#[test]
fn a_missed_keepalive_still_zeroes_the_rank() {
    let mut engine = node(
        &[path(2, 100, 10, 10_000), path(3, 250, 10, 10_000)],
        &[(2, 4), (3, 16)],
    );
    let silent = KeepAliveStats {
        last_heard: Millis::from_duration(at(1_000)),
        interval_estimate_ms: 100,
    };
    engine.keepalive.insert(mac(3), silent).unwrap();
    assert_eq!(next_hop(&engine, 10_100), Some(mac(2)));
}

#[test]
fn a_late_path_through_a_clean_neighbour_loses_to_a_lossy_live_one() {
    let engine = node(
        &[path(2, 250, 10, 10_000), path(3, 100, 12, 12_000)],
        &[(2, 16), (3, 4)],
    );
    assert_eq!(next_hop(&engine, 12_000), Some(mac(3)));
}

#[test]
fn an_authenticated_mesh_ranks_by_tq_alone() {
    let mut engine = node(&[path(2, 200, 10, 10_000)], &[(2, 4)]);
    engine.set_require_proof(true);
    assert_eq!(engine.echo_ratio(mac(2)), None);
    let path = engine.originator_table[&mac(DEST)].paths[0].clone();
    assert_eq!(engine.effective_tq(at(10_100), &path), 200);
}

#[test]
fn the_reflood_advertises_the_scaled_tq() {
    // DEST's OGM through 2, who echoed 4 of 16. The engine's only path.
    let advertised = |echoed| {
        let mut engine = node(&[path(2, 200, 1, 10_000)], &[(2, echoed)]);
        let mut origin = Engine::new(mac(DEST));
        let mut tx = [0u8; 256];
        let mut ogm = Vec::new();
        for _ in 0..2 {
            ogm = origin
                .produce_periodic_broadcast(at(10_000), &mut tx)
                .unwrap()
                .to_vec();
            origin.on_interface_emitted(0, at(10_000));
        }
        ogm[OGM_TTL] -= 1;
        let mut data = Mac::BROADCAST.0.to_vec();
        data.extend_from_slice(&mac(2).0);
        data.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
        data.extend_from_slice(&ogm);
        let parsed = LinkFrame::ref_from_prefix(&data).unwrap().0;
        let mut out = [0u8; 256];
        let mut reply: LinkFrameDataMut<'_> = (&mut out[..]).into();
        engine.handle_rx(at(10_100), parsed, None, &mut reply, &mut ());
        assert_eq!(reply.payload[1], BATMAN_VERSION);
        let direct = engine.originator_table[&mac(DEST)].paths[0].last_tq;
        (direct, reply.payload[OGM_TQ])
    };
    let (heard, clean) = advertised(16);
    assert_eq!(clean, heard);
    let (heard, lossy) = advertised(4);
    assert_eq!(u32::from(lossy), (u32::from(heard) * 132) >> 8);
}
