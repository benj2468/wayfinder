//! Design 42 §4 phase 1: the engine runs the real router over the sandbox's
//! radio world and the routing behaviours the page shows come out of it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use wayfinder_sandbox::Engine;
use wayfinder_sandbox::Scenario;
use wayfinder_sandbox::Snapshot;
use wayfinder_sandbox::csma::CsmaPreset;
use wayfinder_sandbox::scenario::EventSpec;
use wayfinder_sandbox::scenario::JammerSpec;
use wayfinder_sandbox::scenario::NodeSpec;
use wayfinder_sandbox::scenario::Radio;
use wayfinder_sandbox::scenario::RouterSettings;
use wayfinder_sandbox::scenario::StreamSpec;

/// 20 dBm at 2.4 GHz with a 300 m cut-off: a node 200 m away is heard at
/// about -66 dBm (≈98% per frame), one 400 m away not at all. So nodes 200 m
/// apart on a line hear only their neighbours.
fn radio() -> Radio {
    Radio {
        tx_power_dbm: 20.0,
        max_range_m: 300.0,
        freq_hz: 2.4e9,
        bitrate_bps: 250_000.0,
        capture_db: 6.0,
        noise_sigma_db: 1.5,
        delivery_steepness: 0.3,
        tx_delay_ms: 10.0,
        csma: None,
    }
}

fn node(name: &str, x: f64, y: f64) -> NodeSpec {
    NodeSpec {
        name: name.into(),
        x,
        y,
    }
}

fn stream(src: &str, dst: &str, rate_hz: f64, start_s: f64) -> StreamSpec {
    StreamSpec {
        src: src.into(),
        dst: dst.into(),
        rate_hz,
        start_s,
    }
}

fn kill(at_s: f64, name: &str) -> EventSpec {
    EventSpec {
        at_s,
        kill: Some(name.into()),
        revive: None,
    }
}

fn revive(at_s: f64, name: &str) -> EventSpec {
    EventSpec {
        at_s,
        kill: None,
        revive: Some(name.into()),
    }
}

fn scenario(nodes: Vec<NodeSpec>) -> Scenario {
    Scenario {
        schema: 1,
        seed: 7,
        duration_s: 120.0,
        radio: radio(),
        router: RouterSettings {
            trickle_ms: [1000, 8000],
            keepalive_ms: None,
        },
        nodes,
        jammers: vec![],
        streams: vec![],
        events: vec![],
        mac_seed: None,
    }
}

fn line_of_three() -> Scenario {
    let mut s = scenario(vec![
        node("a", 0.0, 0.0),
        node("b", 200.0, 0.0),
        node("c", 400.0, 0.0),
    ]);
    s.streams = vec![stream("a", "c", 5.0, 10.0)];
    s
}

fn path(snap: &Snapshot, stream: usize) -> Option<Vec<&str>> {
    snap.streams[stream]
        .path
        .as_ref()
        .map(|p| p.iter().map(String::as_str).collect())
}

/// Share of the packets stream `idx` sent between two snapshots that arrived
/// by the later one.
fn delivery(before: &Snapshot, after: &Snapshot, idx: usize) -> f64 {
    let sent = after.streams[idx].sent - before.streams[idx].sent;
    let got = after.streams[idx].delivered - before.streams[idx].delivered;
    assert!(sent > 0, "nothing sent in the window");
    got as f64 / sent as f64
}

fn run_to(engine: &mut Engine, t_s: u64) -> Snapshot {
    engine.run_until(t_s * 1000);
    engine.snapshot()
}

#[test]
fn a_line_of_three_converges_through_its_middle() {
    let mut e = Engine::new(&line_of_three()).unwrap();
    let snap = run_to(&mut e, 10);
    assert_eq!(snap.t_ms, 10_000);
    assert_eq!(path(&snap, 0), Some(vec!["a", "b", "c"]));
    let ends: Vec<usize> = snap.nodes.iter().map(|n| n.neighbours).collect();
    assert_eq!(ends, vec![1, 2, 1], "each hears only its neighbours");
    // Links are reported as each router sees them.
    assert!(
        snap.links
            .iter()
            .any(|l| l.node == "a" && l.neighbour == "b" && l.quality.is_some())
    );
    assert!(
        !snap
            .links
            .iter()
            .any(|l| l.node == "a" && l.neighbour == "c")
    );
}

#[test]
fn traffic_crosses_a_grid() {
    // 3×3 at 200 m: diagonals (283 m) are in range, opposite corners are not.
    let mut nodes = vec![];
    for row in 0..3 {
        for col in 0..3 {
            nodes.push(node(
                &format!("n{row}{col}"),
                200.0 * col as f64,
                200.0 * row as f64,
            ));
        }
    }
    let mut s = scenario(nodes);
    s.streams = vec![stream("n00", "n22", 10.0, 10.0)];
    let mut e = Engine::new(&s).unwrap();
    let start = run_to(&mut e, 10);
    let end = run_to(&mut e, 40);
    let p = path(&end, 0).expect("a route across the grid");
    assert!(p.len() >= 3, "opposite corners are out of range: {p:?}");
    // Every hop is a shared channel, so packets are lost to collisions,
    // half-duplex and fading, and the radio counters account for it. With a
    // node forwarding as a frame lands, after up to 10 ms (design 50), seeds
    // 0-9 deliver 53-75% here, seed 7 the 53%; the Python engine gives seeds
    // 0 and 7 59% and 60%. On the old tick grid this seed gave 83%, a phase
    // draw: Python's tick timing gave seed 0 53%. The point here is that
    // traffic crosses, not how well a 4-hop route over ALOHA does.
    let d = delivery(&start, &end, 0);
    assert!(d >= 0.45, "delivered {d}");
    let lost: u64 = end
        .nodes
        .iter()
        .map(|n| n.collisions + n.half_duplex_losses + n.noise_losses)
        .sum();
    assert!(lost > 0, "a crowded grid loses some frames on the air");
}

/// A diamond: `a` reaches `c` through either `b1` or `b2`, never directly.
fn diamond() -> Scenario {
    let mut s = scenario(vec![
        node("a", 0.0, 0.0),
        node("b1", 200.0, 100.0),
        node("b2", 200.0, -100.0),
        node("c", 400.0, 0.0),
    ]);
    s.streams = vec![stream("a", "c", 5.0, 10.0)];
    s
}

#[test]
fn killing_the_relay_in_use_reroutes_through_the_other() {
    let relay = {
        let mut e = Engine::new(&diamond()).unwrap();
        let snap = run_to(&mut e, 30);
        let p = path(&snap, 0).expect("converged");
        assert_eq!(p.len(), 3, "{p:?}");
        p[1].to_string()
    };
    let other = if relay == "b1" { "b2" } else { "b1" };

    let mut s = diamond();
    s.events = vec![kill(30.0, &relay)];
    let mut e = Engine::new(&s).unwrap();
    let snap = run_to(&mut e, 31);
    assert!(!snap.nodes.iter().find(|n| n.name == relay).unwrap().up);
    let before = run_to(&mut e, 80);
    let after = run_to(&mut e, 90);
    assert_eq!(path(&after, 0), Some(vec!["a", other, "c"]));
    let d = delivery(&before, &after, 0);
    assert!(d >= 0.8, "delivered {d} after the reroute");
}

#[test]
fn a_rebooted_relay_starts_empty_and_relearns_its_routes() {
    let mut s = line_of_three();
    s.events = vec![kill(20.0, "b"), revive(30.0, "b")];
    let mut e = Engine::new(&s).unwrap();
    let up = run_to(&mut e, 20);
    assert_eq!(path(&up, 0), Some(vec!["a", "b", "c"]));

    let down = run_to(&mut e, 25);
    let a_to_c_while_down = delivery(&up, &down, 0);
    assert!(
        a_to_c_while_down < 0.1,
        "delivered {a_to_c_while_down} through a dead relay"
    );

    e.run_until(30_001);
    let b = e.snapshot().nodes[1].clone();
    assert!(b.up);
    assert_eq!(b.neighbours, 0, "a revived router is a fresh one");

    let before = run_to(&mut e, 50);
    let after = run_to(&mut e, 60);
    assert_eq!(path(&after, 0), Some(vec!["a", "b", "c"]));
    assert!(delivery(&before, &after, 0) >= 0.9);
}

#[test]
fn a_jammer_beside_the_destination_stops_delivery_only_while_it_is_on() {
    let mut s = line_of_three();
    s.jammers = vec![JammerSpec {
        x: 410.0,
        y: 0.0,
        power_dbm: 20.0,
        on_s: 30.0,
        off_s: Some(50.0),
    }];
    let mut e = Engine::new(&s).unwrap();
    let clear = run_to(&mut e, 20);
    let jam_on = run_to(&mut e, 30);
    assert!(delivery(&clear, &jam_on, 0) >= 0.9);
    let jam_end = run_to(&mut e, 50);
    assert!(delivery(&jam_on, &jam_end, 0) < 0.05);
    assert!(
        jam_end.nodes[2].jammed > 0,
        "c counts what it lost to the jammer"
    );
    let late = run_to(&mut e, 80);
    let recovered = run_to(&mut e, 90);
    assert!(delivery(&late, &recovered, 0) >= 0.9);
}

#[test]
fn a_seed_reproduces_a_run_exactly_and_another_seed_does_not() {
    let mut s = diamond();
    s.events = vec![kill(30.0, "b1"), revive(45.0, "b1")];
    let run = |seed: u64| {
        let mut s = s.clone();
        s.seed = seed;
        let mut e = Engine::new(&s).unwrap();
        (1..=12).map(|i| run_to(&mut e, i * 5)).collect::<Vec<_>>()
    };
    assert_eq!(run(3), run(3));
    assert_ne!(run(3), run(4));
}

#[test]
fn run_until_stops_at_the_scenario_duration() {
    let mut s = line_of_three();
    s.duration_s = 15.0;
    let mut e = Engine::new(&s).unwrap();
    e.run_until(60_000);
    assert_eq!(e.now_ms(), 15_000);
    // Going backwards is a no-op, not a panic.
    e.run_until(1_000);
    assert_eq!(e.now_ms(), 15_000);
}

// --- validation ---------------------------------------------------------

fn rejects(s: &Scenario, needle: &str) {
    let err = Engine::new(s).err().expect("should be rejected");
    assert!(
        err.to_string().contains(needle),
        "expected {needle:?} in {err}"
    );
}

#[test]
fn the_section_3_4_limits_are_enforced() {
    let many = |n: usize| {
        (0..n)
            .map(|i| node(&format!("n{i}"), i as f64, 0.0))
            .collect()
    };
    assert!(Engine::new(&scenario(many(64))).is_ok());
    rejects(&scenario(many(65)), "64 nodes");

    let mut s = line_of_three();
    s.duration_s = 601.0;
    rejects(&s, "600");

    let mut s = line_of_three();
    s.streams = vec![stream("a", "c", 1.0, 0.0); 9];
    rejects(&s, "8 streams");

    let mut s = line_of_three();
    s.jammers = vec![
        JammerSpec {
            x: 0.0,
            y: 0.0,
            power_dbm: 10.0,
            on_s: 0.0,
            off_s: None,
        };
        9
    ];
    rejects(&s, "8 jammers");
}

#[test]
fn non_finite_numbers_are_rejected() {
    let mut s = line_of_three();
    s.nodes[1].x = f64::NAN;
    rejects(&s, "finite");
    let mut s = line_of_three();
    s.radio.tx_power_dbm = f64::INFINITY;
    rejects(&s, "finite");
    let mut s = line_of_three();
    s.streams[0].rate_hz = f64::NAN;
    rejects(&s, "finite");
}

#[test]
fn malformed_references_are_rejected() {
    let mut s = line_of_three();
    s.nodes[2].name = "a".into();
    rejects(&s, "duplicate");
    let mut s = line_of_three();
    s.streams[0].dst = "nobody".into();
    rejects(&s, "nobody");
    let mut s = line_of_three();
    s.events = vec![kill(10.0, "ghost")];
    rejects(&s, "ghost");
    let mut s = line_of_three();
    s.events = vec![EventSpec {
        at_s: 1.0,
        kill: Some("a".into()),
        revive: Some("a".into()),
    }];
    rejects(&s, "exactly one");
    let mut s = line_of_three();
    s.schema = 2;
    rejects(&s, "schema");
    let mut s = line_of_three();
    s.router.trickle_ms = [5000, 1000];
    rejects(&s, "trickle");
}

#[test]
fn the_design_example_parses() {
    let json = r#"{
      "schema": 1, "seed": 7, "duration_s": 120,
      "radio": { "tx_power_dbm": 24, "max_range_m": 700, "freq_hz": 2.4e9,
                 "bitrate_bps": 250000, "capture_db": 6 },
      "router": { "trickle_ms": [1000, 8000], "keepalive_ms": null },
      "nodes":   [ { "name": "hq", "x": 0, "y": 0 },
                   { "name": "team", "x": 500, "y": 0 },
                   { "name": "n12", "x": 250, "y": 100 } ],
      "jammers": [ { "x": 450, "y": 0, "power_dbm": 20, "on_s": 30, "off_s": null } ],
      "streams": [ { "src": "team", "dst": "hq", "rate_hz": 10, "start_s": 20 } ],
      "events":  [ { "at_s": 60, "kill": "n12" }, { "at_s": 120, "revive": "n12" } ]
    }"#;
    let s = Scenario::from_json(json).unwrap();
    assert_eq!(s.nodes.len(), 3);
    assert_eq!(
        s.radio.noise_sigma_db, 1.5,
        "defaults to the Python model's"
    );
    assert_eq!(
        s.radio.tx_delay_ms, 10.0,
        "a radio that names no transmit delay gets design 50's default"
    );
    assert!(Scenario::from_json(r#"{"schema": 1}"#).is_err());
    assert!(Scenario::from_json(&json.replace("\"seed\"", "\"sneed\"")).is_err());
}

// --- edge cases a visitor's tab must survive (§5) ------------------------

#[test]
fn edge_cases_run_without_panicking() {
    let mut cases = vec![scenario(vec![])];

    let mut lonely = scenario(vec![node("a", 0.0, 0.0), node("b", 5_000.0, 0.0)]);
    lonely.streams = vec![stream("a", "b", 10.0, 0.0), stream("a", "a", 10.0, 0.0)];
    cases.push(lonely);

    let mut all_dead = line_of_three();
    all_dead.events = vec![
        kill(5.0, "a"),
        kill(5.0, "b"),
        kill(5.0, "c"),
        kill(6.0, "c"),
    ];
    cases.push(all_dead);

    let mut on_top = line_of_three();
    on_top.jammers = vec![JammerSpec {
        x: 200.0,
        y: 0.0,
        power_dbm: 60.0,
        on_s: 0.0,
        off_s: None,
    }];
    on_top.events = vec![revive(1.0, "a"), kill(500.0, "b")];
    cases.push(on_top);

    let mut slow = line_of_three();
    slow.radio.bitrate_bps = 100.0;
    cases.push(slow);

    for s in cases {
        let mut e = Engine::new(&s).unwrap();
        e.run_until(u64::MAX);
        let snap = e.snapshot();
        assert_eq!(snap.t_ms, 120_000);
    }
}

#[test]
fn a_stream_with_no_route_counts_its_packets_as_lost() {
    let mut s = scenario(vec![node("a", 0.0, 0.0), node("b", 5_000.0, 0.0)]);
    s.streams = vec![stream("a", "b", 10.0, 0.0)];
    let mut e = Engine::new(&s).unwrap();
    let snap = run_to(&mut e, 10);
    assert_eq!(snap.streams[0].sent, 100);
    assert_eq!(snap.streams[0].delivered, 0);
    assert_eq!(snap.streams[0].path, None);
}

#[test]
fn the_bounds_beyond_section_3_4_are_enforced() {
    let mut s = line_of_three();
    s.streams[0].rate_hz = 100.0;
    assert!(Engine::new(&s).is_ok(), "the fastest rate is allowed");
    s.streams[0].rate_hz = 100.5;
    rejects(&s, "rate_hz");
    let mut s = line_of_three();
    s.streams[0].rate_hz = 0.0;
    rejects(&s, "rate_hz");

    let mut s = line_of_three();
    s.radio.bitrate_bps = 100.0;
    assert!(Engine::new(&s).is_ok(), "the slowest bit rate is allowed");
    s.radio.bitrate_bps = 99.0;
    rejects(&s, "bitrate_bps");

    let mut s = line_of_three();
    s.radio.tx_delay_ms = 0.0;
    assert!(Engine::new(&s).is_ok(), "no transmit delay is allowed");
    s.radio.tx_delay_ms = 100.0;
    assert!(
        Engine::new(&s).is_ok(),
        "the longest transmit delay is allowed"
    );
    s.radio.tx_delay_ms = 100.5;
    rejects(&s, "tx_delay_ms");
    s.radio.tx_delay_ms = -1.0;
    rejects(&s, "tx_delay_ms");

    let mut s = line_of_three();
    s.events = vec![kill(1.0, "a"); 256];
    assert!(Engine::new(&s).is_ok(), "256 events are allowed");
    s.events.push(revive(2.0, "a"));
    rejects(&s, "257 events");

    for trickle in [[9, 8000], [1000, 600_001]] {
        let mut s = line_of_three();
        s.router.trickle_ms = trickle;
        rejects(&s, "trickle");
    }
    let mut s = line_of_three();
    s.router.trickle_ms = [10, 600_000];
    assert!(Engine::new(&s).is_ok(), "the interval range is inclusive");
    for keepalive in [9, 600_001] {
        let mut s = line_of_three();
        s.router.keepalive_ms = Some(keepalive);
        rejects(&s, "keepalive_ms");
    }

    let mut s = line_of_three();
    s.nodes[0].x = 100_000.0;
    assert!(Engine::new(&s).is_ok(), "±100 km is allowed");
    s.nodes[0].x = 100_001.0;
    rejects(&s, "x");
    let mut s = line_of_three();
    s.nodes[0].y = -100_001.0;
    rejects(&s, "y");

    let jammer = |on_s: f64, off_s: Option<f64>| JammerSpec {
        x: 0.0,
        y: 0.0,
        power_dbm: 10.0,
        on_s,
        off_s,
    };
    for off_s in [10.0, 5.0] {
        let mut s = line_of_three();
        s.jammers = vec![jammer(10.0, Some(off_s))];
        rejects(&s, "off_s");
    }
    let mut s = line_of_three();
    s.jammers = vec![jammer(0.0, None)];
    s.jammers[0].power_dbm = 61.0;
    rejects(&s, "power_dbm");

    let mut s = line_of_three();
    s.duration_s = 0.0;
    rejects(&s, "duration_s");
    let mut s = line_of_three();
    s.radio.max_range_m = 0.0;
    rejects(&s, "max_range_m");
}

#[test]
fn a_medium_too_slow_for_its_traffic_drops_at_the_queue() {
    // At 2 kbps an OGM still fits between Trickle rounds, so a and b become
    // neighbours; then a 100 Hz stream of frames that each take tens of
    // milliseconds on the air outruns the medium and a's 32-frame queue
    // overflows. (At 100 bps nothing converges, so a stream's packets die in
    // the router for want of a route and never reach the queue at all.)
    let mut s = scenario(vec![node("a", 0.0, 0.0), node("b", 100.0, 0.0)]);
    s.radio.bitrate_bps = 2_000.0;
    s.streams = vec![stream("a", "b", 100.0, 30.0)];
    let mut e = Engine::new(&s).unwrap();
    let converged = run_to(&mut e, 30);
    assert!(
        converged.nodes[0].neighbours > 0,
        "a and b must be neighbours before the stream starts"
    );
    let snap = run_to(&mut e, 40);
    assert!(snap.streams[0].delivered > 0, "some packets get through");
    assert!(
        snap.nodes[0].queue_drops > 0,
        "no queue drops on a saturated medium: {:?}",
        snap.nodes[0]
    );
}

#[test]
fn a_dead_node_shows_no_neighbours_and_no_links() {
    let mut s = line_of_three();
    s.events = vec![kill(30.0, "b")];
    let mut e = Engine::new(&s).unwrap();
    let before = run_to(&mut e, 29);
    let b = |snap: &Snapshot| snap.nodes.iter().find(|n| n.name == "b").cloned().unwrap();
    assert!(b(&before).neighbours > 0, "b had neighbours while up");
    let after = run_to(&mut e, 31);
    assert!(!b(&after).up);
    assert_eq!(b(&after).neighbours, 0);
    assert!(
        after.links.iter().all(|l| l.node != "b"),
        "a dead node draws no links: {:?}",
        after.links
    );
}

/// Two nodes in range, `a` streaming to `b` fast enough that its radio is
/// nearly always waiting out a 100 ms transmit delay (design 50 §3.2), so a
/// kill or reboot of `a` lands inside a wait.
fn busy_pair(seed: u64) -> Scenario {
    let mut s = scenario(vec![node("a", 0.0, 0.0), node("b", 200.0, 0.0)]);
    s.seed = seed;
    s.duration_s = 30.0;
    s.radio.tx_delay_ms = 100.0;
    s.streams = vec![stream("a", "b", 50.0, 2.0)];
    s
}

/// Design 50 §5: a frame waiting at the head of the queue dies with the node.
/// Nothing leaves a killed node, including the frame it was waiting to send.
#[test]
fn a_node_killed_while_its_frame_waits_sends_nothing() {
    for seed in 0..8 {
        let kill_ms = 10_000 + 37 * seed;
        let mut s = busy_pair(seed);
        s.events = vec![kill(kill_ms as f64 / 1000.0, "a")];
        let mut e = Engine::new(&s).unwrap();
        e.run_until(kill_ms + 1);
        let at_kill = e.snapshot().nodes[0].clone();
        assert!(!at_kill.up);
        e.run_until(e.end_ms());
        let after = e.snapshot().nodes[0].clone();
        assert_eq!(
            after.tx_frames, at_kill.tx_frames,
            "seed {seed}: a dead node put a frame on the air"
        );
    }
}

/// `a` and `b` streaming at each other, listening before they talk.
fn listening_pair() -> Scenario {
    let mut s = scenario(vec![node("a", 0.0, 0.0), node("b", 100.0, 0.0)]);
    s.radio.bitrate_bps = 1e6;
    s.radio.tx_delay_ms = 0.0;
    s.radio.csma = Some(CsmaPreset::Wifi6m);
    s.streams = vec![stream("a", "b", 50.0, 10.0), stream("b", "a", 50.0, 10.0)];
    s
}

/// Design 56 §3.3: what the first try loses, a retry delivers, once.
#[test]
fn listening_radios_resend_what_is_lost() {
    let mut e = Engine::new(&listening_pair()).unwrap();
    e.run_until(e.end_ms());
    let end = e.snapshot();
    for s in &end.streams {
        assert!(s.delivered as f64 > 0.97 * s.sent as f64, "{s:?}");
    }
    let retries: u64 = end.nodes.iter().map(|n| n.retries).sum();
    assert!(retries > 100, "only {retries} retries");
    assert_eq!(end.nodes.iter().map(|n| n.gave_up).sum::<u64>(), 0);
}

/// Design 56 §3.3: on a link that loses many ACKs, a radio hears most frames
/// more than once and hands each to its router once.
#[test]
fn a_repeat_is_not_handed_up_again() {
    let mut s = listening_pair();
    s.radio.tx_power_dbm = 0.0; // about -80 dBm at 100 m: half of it is lost
    let mut e = Engine::new(&s).unwrap();
    e.run_until(e.end_ms());
    let end = e.snapshot();
    let (a, b) = (&end.nodes[0], &end.nodes[1]);
    assert!(b.duplicates > 1000, "only {} repeats", b.duplicates);
    let distinct = a.tx_frames - a.retries;
    assert!(b.rx_frames <= distinct, "{} of {distinct}", b.rx_frames);
}

/// Design 56 §4: with nobody left to acknowledge, a frame is tried seven
/// times and dropped, and the radio works again once the peer is back.
#[test]
fn a_radio_gives_up_on_a_dead_peer_and_recovers_with_it() {
    let mut s = listening_pair();
    s.events = vec![kill(20.0, "b"), revive(60.0, "b")];
    let mut e = Engine::new(&s).unwrap();
    e.run_until(20_000);
    let before = e.snapshot();
    e.run_until(25_000);
    let dead = e.snapshot();
    let gave_up = dead.nodes[0].gave_up - before.nodes[0].gave_up;
    let retries = dead.nodes[0].retries - before.nodes[0].retries;
    assert!(gave_up > 50, "gave up on only {gave_up} frames");
    let per_frame = retries as f64 / gave_up as f64;
    assert!((5.9..6.2).contains(&per_frame), "{per_frame} retries each");
    assert_eq!(dead.nodes[1].tx_frames, before.nodes[1].tx_frames);
    e.run_until(100_000);
    let healed = e.snapshot();
    e.run_until(110_000);
    let end = e.snapshot();
    let arrived = end.streams[0].delivered - healed.streams[0].delivered;
    assert!(arrived > 450, "{arrived} of 500 arrived after the revival");
}

/// Killing and rebooting a radio at awkward moments of an exchange leaves no
/// event of its old life acting on the new one.
#[test]
fn reboots_in_the_middle_of_exchanges_are_harmless() {
    let mut s = listening_pair();
    s.events = (0..100)
        .map(|i| {
            revive(
                20.0 + f64::from(i) * 0.013_7,
                if i % 2 == 0 { "a" } else { "b" },
            )
        })
        .collect();
    let mut e = Engine::new(&s).unwrap();
    e.run_until(100_000);
    let healed = e.snapshot();
    e.run_until(110_000);
    let end = e.snapshot();
    for (before, after) in healed.streams.iter().zip(&end.streams) {
        assert!(after.delivered - before.delivered > 450, "{after:?}");
    }
}

/// The random backoff replaces the transmit delay, whose default is not 0, so
/// a file must say so.
#[test]
fn listening_with_a_transmit_delay_is_refused() {
    let mut s = listening_pair();
    s.radio.tx_delay_ms = 10.0;
    let err = Engine::new(&s).err().unwrap();
    assert!(err.to_string().contains("tx_delay_ms"), "{err}");
}

/// A file from before `csma` reads the same, and writes the same.
#[test]
fn a_file_without_csma_does_not_gain_the_field() {
    let json = serde_json::to_string(&scenario(vec![])).unwrap();
    assert!(!json.contains("csma"));
    let back: Scenario = serde_json::from_str(&json).unwrap();
    assert_eq!(back.radio.csma, None);
    let json = serde_json::to_string(&listening_pair()).unwrap();
    assert!(json.contains(r#""csma":"wifi-6m""#), "{json}");
}
