//! Design 42 §3.4: the page drives the engine through `web::Sandbox`, the one
//! type `wasm-bindgen` exports. Everything crosses the JS boundary as a
//! string or a JS number, so these tests pin what the page can rely on: a
//! refused scenario is a readable reason, not a trap; any JS number is a safe
//! clock target; and a snapshot is the same JSON `sandbox-trace` prints.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::Value;
use wayfinder_sandbox::Engine;
use wayfinder_sandbox::Scenario;
use wayfinder_sandbox::web::Sandbox;

/// Three nodes on a line, a stream end to end, the middle node killed at 6 s.
fn line_json(seed: u64) -> String {
    format!(
        r#"{{
  "schema": 1, "seed": {seed}, "duration_s": 10,
  "radio": {{ "tx_power_dbm": 20, "max_range_m": 300, "freq_hz": 2.4e9,
             "bitrate_bps": 250000, "capture_db": 6 }},
  "router": {{ "trickle_ms": [200, 2000], "keepalive_ms": null }},
  "nodes": [ {{ "name": "a", "x": 0, "y": 0 }},
             {{ "name": "b", "x": 200, "y": 0 }},
             {{ "name": "c", "x": 400, "y": 0 }} ],
  "streams": [ {{ "src": "a", "dst": "c", "rate_hz": 10, "start_s": 2 }} ],
  "events": [ {{ "at_s": 6, "kill": "b" }} ]
}}"#
    )
}

fn snapshot(sandbox: &Sandbox) -> Value {
    serde_json::from_str(&sandbox.snapshot()).unwrap()
}

#[test]
fn a_refused_scenario_is_a_reason_the_page_can_show() {
    let err = Sandbox::new("{ not json", None).err().unwrap();
    assert!(err.starts_with("not a valid scenario"), "{err}");

    let too_long = line_json(1).replace(r#""duration_s": 10"#, r#""duration_s": 601"#);
    let err = Sandbox::new(&too_long, None).err().unwrap();
    assert!(err.contains("duration_s"), "{err}");
}

#[test]
fn the_clock_starts_at_zero_and_ends_at_the_duration() {
    let sandbox = Sandbox::new(&line_json(1), None).unwrap();
    assert_eq!(sandbox.now_ms(), 0.0);
    assert_eq!(sandbox.end_ms(), 10_000.0);
}

#[test]
fn run_until_advances_the_clock_and_stops_at_the_end() {
    let mut sandbox = Sandbox::new(&line_json(1), None).unwrap();
    sandbox.run_until(2500.0);
    assert_eq!(sandbox.now_ms(), 2500.0);
    // A fractional target (animation-frame time × speed) truncates.
    sandbox.run_until(3000.9);
    assert_eq!(sandbox.now_ms(), 3000.0);
    sandbox.run_until(1e9);
    assert_eq!(sandbox.now_ms(), 10_000.0);
    assert!(sandbox.finished());
}

#[test]
fn no_js_number_breaks_the_clock() {
    let mut sandbox = Sandbox::new(&line_json(1), None).unwrap();
    sandbox.run_until(1000.0);
    for t in [f64::NAN, -5.0, f64::NEG_INFINITY, 0.0] {
        sandbox.run_until(t);
        assert_eq!(sandbox.now_ms(), 1000.0, "run_until({t}) moved the clock");
    }
    assert!(!sandbox.finished());
    sandbox.run_until(f64::INFINITY);
    assert_eq!(sandbox.now_ms(), 10_000.0);
}

#[test]
fn the_snapshot_is_the_engines_as_json() {
    let mut sandbox = Sandbox::new(&line_json(3), None).unwrap();
    let mut engine = Engine::new(&Scenario::from_json(&line_json(3)).unwrap()).unwrap();
    sandbox.run_until(8000.0);
    engine.run_until(8000);
    assert_eq!(
        snapshot(&sandbox),
        serde_json::to_value(engine.snapshot()).unwrap()
    );
}

#[test]
fn a_seed_overrides_the_files() {
    let mut overridden = Sandbox::new(&line_json(1), Some(7)).unwrap();
    let mut from_file = Sandbox::new(&line_json(7), None).unwrap();
    let mut other = Sandbox::new(&line_json(1), None).unwrap();
    for s in [&mut overridden, &mut from_file, &mut other] {
        s.run_until(10_000.0);
    }
    assert_eq!(snapshot(&overridden), snapshot(&from_file));
    assert_ne!(snapshot(&overridden), snapshot(&other));
}

#[test]
fn a_signed_sandbox_takes_its_secret_in_hexadecimal() {
    for bad in [
        "",
        "07",
        &"0g".repeat(32),
        &"07".repeat(33),
        &"é".repeat(32),
    ] {
        let err = Sandbox::signed(&line_json(1), bad).err().unwrap();
        assert!(err.contains("64 hexadecimal digits"), "{err}");
    }
    let mut sandbox = Sandbox::signed(&line_json(1), &"0F".repeat(32)).unwrap();
    sandbox.run_until(5_000.0);

    let scenario = Scenario::from_json(&line_json(1)).unwrap();
    let mut engine = Engine::signed(&scenario, &[15; 32]).unwrap();
    engine.run_until(5_000);
    assert_eq!(
        snapshot(&sandbox),
        serde_json::to_value(engine.snapshot()).unwrap()
    );
}

#[test]
fn an_attacker_plays_through_numbers_and_strings() {
    let mut sandbox = Sandbox::new(&line_json(1), None).unwrap();
    let a = sandbox.add_attacker(200.0, 50.0, 20.0).unwrap();
    sandbox.run_until(1_000.0);
    let heard: Value = serde_json::from_str(&sandbox.take_heard(a)).unwrap();
    let first = heard[0].as_array().unwrap();
    assert!(first[0].as_u64().unwrap() < 1_000_000);
    assert!(first[1].as_i64().unwrap() < 0);
    // Every node's first frame is a broadcast.
    assert!(first[2].as_str().unwrap().starts_with("ffffffffffff02"));

    assert_eq!(sandbox.attacker_send(a, &[0xff; 125]), 4_000.0);
    assert_eq!(sandbox.attacker_send(a, &[0xff; 125]), 0.0);
    sandbox.run_until(1_100.0);
    // On a free radio: no number that rounds to no time jams.
    for ms in [f64::NAN, -1.0, 0.0, 0.0005] {
        assert!(!sandbox.attacker_jam(a, ms), "attackerJam({ms}) jammed");
    }
    assert!(sandbox.attacker_jam(a, 1.5));
    sandbox.move_attacker(a, 0.0, 0.0).unwrap();
    assert!(sandbox.move_attacker(a, f64::NAN, 0.0).is_err());
}
