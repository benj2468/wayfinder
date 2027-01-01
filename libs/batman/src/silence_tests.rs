//! Sinking a silent route before dropping it, and never relaying a packet back
//! to the neighbour it came from (design 62 §11).

use core::time::Duration;

use interfaces::engine::FrameSink;
use interfaces::engine::MeshRoutingEngine;
use interfaces::engine::RoutingAction;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameData;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use interfaces::time::Millis;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::MAX_MISSED_OGMS;
use crate::NeighborStats;
use crate::OriginatorRecord;
use crate::TrickleTimer;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanCertReqPacket;
use crate::wire::BatmanEchoPacket;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::BatmanUnicastPacket;
use crate::wire::ETH_P_BATMAN;
use crate::wire::McastAuthForm;
use crate::wire::McastPacketView;
use crate::wire::write_mcast;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

const ME: u8 = 1;
const DEST: u8 = 9;
const I_MIN: Duration = Duration::from_secs(1);
const I_MAX_MS: u32 = 32_000;

fn at(ms: u32) -> Duration {
    Duration::from_millis(ms.into())
}

/// A path via `via` with a learned interval, last heard at `heard_ms`.
fn path(via: u8, tq: u8, seqno: u32, heard_ms: u32, interval_ms: u32) -> NeighborStats {
    NeighborStats {
        neighbor_ident: mac(via),
        last_tq: tq,
        last_ttl: 0,
        route_status: crate::wire::ROUTE_UNSAID,
        last_seqno: seqno,
        last_heard: Millis::from_duration(at(heard_ms)),
        interval_estimate_ms: interval_ms,
    }
}

/// A node on a 1 s to 32 s schedule with no routes.
fn empty_node() -> BatmanEngine<8> {
    let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(ME)));
    engine.configure_interface_ogm(0, I_MIN, at(I_MAX_MS), Duration::ZERO);
    engine
}

/// Give `engine` exactly `paths` to `dest`.
fn add_route(engine: &mut BatmanEngine<8>, dest: u8, paths: &[NeighborStats]) {
    let record = OriginatorRecord {
        last_heard: paths[0].last_heard,
        neighbor_ident: mac(dest),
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
    engine.originator_table.insert(mac(dest), record).unwrap();
}

/// [`empty_node`] holding exactly `paths` to `DEST`.
fn node(paths: &[NeighborStats]) -> BatmanEngine<8> {
    let mut engine = empty_node();
    add_route(&mut engine, DEST, paths);
    engine
}

fn next_hop(engine: &BatmanEngine<8>, now_ms: u32) -> Option<Mac> {
    engine.next_hop(at(now_ms), mac(DEST))
}

fn link_frame(from: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(mac(ME).as_bytes());
    frame.extend_from_slice(mac(from).as_bytes());
    frame.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Every frame the engine emitted, as `(next hop, payload)`.
#[derive(Default)]
struct Emitted(Vec<(Mac, Vec<u8>)>);

impl FrameSink for Emitted {
    fn push(&mut self, frame: LinkFrameData<'_>) -> bool {
        self.0.push((frame.dst, frame.payload.to_vec()));
        true
    }
}

/// Hand `engine` a frame from neighbour `from`. Returns where it relayed the
/// packet, if it did, and what it pushed to the sink.
fn receive(
    engine: &mut BatmanEngine<8>,
    now: Duration,
    from: u8,
    payload: &[u8],
) -> (Option<Mac>, Emitted) {
    let bytes = link_frame(from, payload);
    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
    let mut buf = [0u8; 256];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    let mut sink = Emitted::default();
    let action = engine.handle_rx(now, frame, None, &mut reply, &mut sink);
    assert!(!matches!(action, RoutingAction::DeliverLocal));
    let relayed = (reply.protocol == ETH_P_BATMAN).then_some(reply.dst);
    (relayed, sink)
}

fn feed_ogm(engine: &mut BatmanEngine<8>, via: u8, seqno: u32, now: Duration) {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq: 255,
        tvlv_len: 0,
    };
    receive(engine, now, via, ogm.as_bytes());
}

/// The bug (wf-q7ne): the sender's gaps double while the receiver has learned
/// only the short ones, so one or two lost OGMs outlasted the path.
#[test]
fn a_route_survives_two_ogms_lost_anywhere_in_the_backoff() {
    for i_max in [32, 128].map(Duration::from_secs) {
        for (seed, heard, lost) in (0..50)
            .flat_map(|seed| (2..=10).map(move |heard| (seed, heard)))
            .flat_map(|(seed, heard)| [0, 1, 2].map(|lost| (seed, heard, lost)))
        {
            let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(ME)));
            engine.configure_interface_ogm(0, I_MIN, i_max, Duration::ZERO);
            let mut timer = TrickleTimer::new(I_MIN, i_max, Duration::ZERO, seed);
            let mut now = Duration::ZERO;
            let mut fire = || {
                now += timer.time_until(now);
                timer.on_emit(now);
                now
            };
            for seqno in 1..=heard {
                feed_ogm(&mut engine, 2, seqno, fire());
            }
            for _ in 0..lost {
                fire();
            }
            let arrival = fire();
            engine.purge_stale(arrival);
            assert_eq!(
                engine.next_hop(arrival, mac(DEST)),
                Some(mac(2)),
                "i_max {i_max:?}, seed {seed}: {lost} lost after {heard} heard"
            );
        }
    }
}

#[test]
fn a_young_route_is_dropped_once_three_more_ogms_are_overdue() {
    // Learned 1 s, so the next three gaps are at most 4, 8 and 16 s.
    let mut engine = node(&[path(2, 200, 10, 10_000, 1_000)]);
    engine.purge_stale(at(38_000));
    assert_eq!(next_hop(&engine, 38_000), Some(mac(2)));
    assert_eq!(next_hop(&engine, 38_001), None);
    engine.purge_stale(at(38_001));
    assert!(engine.originator_table.is_empty());
}

#[test]
fn a_mature_route_is_dropped_exactly_when_it_was() {
    for interval_ms in [I_MAX_MS / 2, 24_000, I_MAX_MS] {
        let drop_ms = 10_000 + MAX_MISSED_OGMS * interval_ms;
        let engine = node(&[path(2, 200, 10, 10_000, interval_ms)]);
        assert_eq!(next_hop(&engine, drop_ms), Some(mac(2)));
        assert_eq!(next_hop(&engine, drop_ms + 1), None);
    }
}

#[test]
fn no_route_is_dropped_sooner_than_six_intervals() {
    for interval_ms in [1, 500, 1_000, 8_000, 64_000, 1 << 28] {
        let engine = node(&[path(2, 200, 10, 0, interval_ms)]);
        assert_eq!(
            next_hop(&engine, MAX_MISSED_OGMS * interval_ms),
            Some(mac(2)),
            "learned {interval_ms} ms"
        );
    }
    // Past the type's range the budget saturates instead of wrapping short.
    let engine = node(&[path(2, 200, 10, 0, u32::MAX)]);
    assert_eq!(next_hop(&engine, 1 << 30), Some(mac(2)));
}

#[test]
fn a_path_silent_for_three_intervals_yields_to_newer_news() {
    let silent = path(2, 200, 10, 10_000, 1_000);
    let engine = node(&[silent.clone(), path(3, 100, 11, 10_500, 1_000)]);
    assert_eq!(next_hop(&engine, 13_000), Some(mac(2)));
    assert_eq!(next_hop(&engine, 13_001), Some(mac(3)));

    let engine = node(&[silent.clone(), path(3, 100, 10, 10_500, 1_000)]);
    assert_eq!(next_hop(&engine, 15_000), Some(mac(2)), "same news");

    let engine = node(&[silent]);
    assert_eq!(next_hop(&engine, 15_000), Some(mac(2)), "nothing else");
}

#[test]
fn newer_news_is_compared_across_the_wrap() {
    let engine = node(&[
        path(2, 200, u32::MAX, 10_000, 1_000),
        path(3, 100, 0, 10_500, 1_000),
    ]);
    assert_eq!(next_hop(&engine, 13_001), Some(mac(3)));
}

/// The two survivors of a dead relay (design 62 §3.2). `a` used the dead `b`;
/// `c` lost the destination's last few OGMs and heard `a` more recently. Every
/// copy is of the same OGM, so neither may move to the other on age alone.
#[test]
fn two_nodes_do_not_pick_each_other() {
    const A: u8 = 2;
    const B: u8 = 3;
    const C: u8 = 4;
    let a = node(&[
        path(B, 200, 10, 10_000, 1_000),
        path(C, 100, 10, 13_000, 1_000),
    ]);
    let c = node(&[
        path(DEST, 200, 10, 10_000, 1_000),
        path(A, 100, 10, 13_000, 1_000),
    ]);
    assert_eq!(next_hop(&a, 15_000), Some(mac(B)));
    assert_eq!(next_hop(&c, 15_000), Some(mac(DEST)));
}

/// On a backed-off schedule one lost OGM must not move traffic off a good
/// relay, although the destination's other radio delivered a newer number to a
/// poor one (design 62 §6.5).
#[test]
fn one_lost_ogm_does_not_leave_a_good_relay_for_a_poor_one() {
    let engine = node(&[
        path(2, 200, 10, 100_000, 24_000),
        path(3, 60, 11, 130_000, 24_000),
    ]);
    // Two gaps of at most `i_max` each, one OGM lost between them.
    assert_eq!(next_hop(&engine, 100_000 + 2 * I_MAX_MS), Some(mac(2)));
}

/// One packet of each type a relay forwards by its `dest`, addressed to `DEST`.
fn relayed_packets() -> [(&'static str, Vec<u8>); 3] {
    let unicast = BatmanUnicastPacket {
        packet_type: BatmanPacketType::Unicast.as_u8(),
        version: BATMAN_VERSION,
        ttl: 10,
        dest: mac(DEST),
    };
    let echo = BatmanEchoPacket {
        packet_type: BatmanPacketType::EchoRequest.as_u8(),
        version: BATMAN_VERSION,
        ttl: 10,
        dest: mac(DEST),
        orig: mac(7),
        seqno: 1u16.to_be(),
        req_hops: 0,
        hops: 0,
    };
    let cert = BatmanCertReqPacket {
        packet_type: BatmanPacketType::CertReq.as_u8(),
        version: BATMAN_VERSION,
        ttl: 10,
        dest: mac(DEST),
    };
    [
        ("unicast", unicast.as_bytes().to_vec()),
        ("echo", echo.as_bytes().to_vec()),
        ("credential", cert.as_bytes().to_vec()),
    ]
}

#[test]
fn a_relay_uses_its_next_best_path_rather_than_send_a_packet_back() {
    for (what, packet) in relayed_packets() {
        // 3 is sunk: silent for more than three intervals, and behind.
        let mut engine = node(&[
            path(2, 200, 12, 14_000, 1_000),
            path(3, 100, 10, 10_000, 1_000),
        ]);
        let now = at(14_000);
        assert_eq!(engine.next_hop(now, mac(DEST)), Some(mac(2)));
        let (relayed, _) = receive(&mut engine, now, 2, &packet);
        assert_eq!(relayed, Some(mac(3)), "{what} from the best next hop");
        let (relayed, _) = receive(&mut engine, now, 7, &packet);
        assert_eq!(relayed, Some(mac(2)), "{what} from anyone else");
    }
}

#[test]
fn a_relay_drops_a_packet_it_could_only_send_back() {
    for (what, packet) in relayed_packets() {
        let mut engine = node(&[path(2, 200, 12, 14_000, 1_000)]);
        let (relayed, _) = receive(&mut engine, at(14_000), 2, &packet);
        assert_eq!(relayed, None, "{what}");
        // What this node sends itself still goes there.
        assert_eq!(next_hop(&engine, 14_000), Some(mac(2)));
    }
}

/// A path that would not be selected at all is no way round either.
#[test]
fn a_relay_never_detours_over_an_expired_path() {
    for (what, packet) in relayed_packets() {
        let mut engine = node(&[
            path(2, 200, 12, 50_000, 1_000),
            path(3, 100, 10, 10_000, 1_000),
        ]);
        let (relayed, _) = receive(&mut engine, at(50_000), 2, &packet);
        assert_eq!(relayed, None, "{what}");
    }
}

#[test]
fn a_multicast_destination_that_leads_back_leaves_the_list() {
    let heard = |via| path(via, 200, 10, 10_000, 1_000);
    let mut engine = empty_node();
    add_route(&mut engine, 5, &[heard(2)]);
    add_route(&mut engine, 6, &[heard(2), heard(4)]);
    add_route(&mut engine, 7, &[heard(3)]);
    let mut buf = [0u8; 128];
    let dests = [mac(5), mac(6), mac(7)];
    let len = write_mcast(10, McastAuthForm::Tag, &dests, b"data", &mut buf).unwrap();

    let before = engine.mcast_unroutable_dests;
    let (_, sent) = receive(&mut engine, at(10_000), 2, &buf[..len]);
    let mut groups: Vec<(Mac, Vec<Mac>)> = sent
        .0
        .iter()
        .map(|(hop, payload)| {
            let view = McastPacketView::parse(payload).unwrap();
            (*hop, view.dests.to_vec())
        })
        .collect();
    groups.sort();
    assert_eq!(
        groups,
        [(mac(3), vec![mac(7)]), (mac(4), vec![mac(6)])],
        "5 is reachable only through the sender"
    );
    assert_eq!(engine.mcast_unroutable_dests, before + 1);
}

/// Our own frame heard back (a repeater, or a forged source) carries no path:
/// a next hop that is this node leads nowhere.
#[test]
fn an_ogm_from_our_own_address_is_not_a_path() {
    let mut engine: BatmanEngine<8> = crate::two_way(BatmanEngine::new(mac(ME)));
    feed_ogm(&mut engine, ME, 1, Duration::ZERO);
    assert!(!engine.originator_table.contains_key(&mac(DEST)));
    assert_eq!(engine.next_hop(Duration::ZERO, mac(DEST)), None);
}
