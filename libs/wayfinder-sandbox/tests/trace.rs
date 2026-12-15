//! Design 42 §5: the parity test runs one scenario file through both engines.
//! `sandbox-trace` is this engine's half: it runs a file and prints a snapshot
//! every few simulated seconds, as JSON Lines, so a pytest can compute
//! delivery over time from the same file it hands the Python simulator.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::process::Command;
use std::process::Stdio;

use serde_json::Value;
use wayfinder_sandbox::trace::TraceOptions;
use wayfinder_sandbox::trace::parse_args;
use wayfinder_sandbox::trace::trace;

/// Three nodes 200 m apart on a line (each hears only its neighbours at this
/// radio), a stream end to end, and the middle node killed at 6 s.
fn line_json(seed: u64, duration_s: f64) -> String {
    format!(
        r#"{{
  "schema": 1, "seed": {seed}, "duration_s": {duration_s},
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

fn opts(every_ms: u64) -> TraceOptions {
    TraceOptions {
        seed: None,
        every_ms,
    }
}

fn run(json: &str, opts: &TraceOptions) -> Vec<Value> {
    let mut out = Vec::new();
    trace(json, opts, &mut out).unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn times(lines: &[Value]) -> Vec<u64> {
    lines.iter().map(|l| l["t_ms"].as_u64().unwrap()).collect()
}

#[test]
fn one_snapshot_per_step_ending_at_the_duration() {
    let lines = run(&line_json(1, 5.0), &opts(1000));
    assert_eq!(times(&lines), [1000, 2000, 3000, 4000, 5000]);
}

#[test]
fn a_duration_off_the_step_grid_still_ends_with_the_final_state() {
    let lines = run(&line_json(1, 2.5), &opts(1000));
    assert_eq!(times(&lines), [1000, 2000, 2500]);
}

#[test]
fn each_line_is_a_full_snapshot_with_the_streams_counts() {
    let lines = run(&line_json(1, 10.0), &opts(1000));
    let stream = |i: usize| &lines[i]["streams"][0];
    // Before the stream starts nothing is sent; by 5 s the line has converged
    // and packets arrive over b; after b dies at 6 s, none do.
    assert_eq!(stream(0)["sent"], 0);
    let delivered_5s = stream(4)["delivered"].as_u64().unwrap();
    assert!(delivered_5s > 0, "nothing delivered by 5 s: {}", lines[4]);
    assert_eq!(stream(4)["path"], serde_json::json!(["a", "b", "c"]));
    assert_eq!(
        stream(9)["delivered"].as_u64().unwrap(),
        stream(6)["delivered"].as_u64().unwrap()
    );
    assert_eq!(lines[9]["nodes"][1]["up"], false);
}

#[test]
fn the_seed_option_is_the_same_as_editing_the_files_seed() {
    let overridden = run(
        &line_json(7, 8.0),
        &TraceOptions {
            seed: Some(3),
            every_ms: 500,
        },
    );
    let edited = run(&line_json(3, 8.0), &opts(500));
    let other = run(&line_json(7, 8.0), &opts(500));
    assert_eq!(overridden, edited);
    assert_ne!(overridden, other, "seeds 3 and 7 ran identically");
}

#[test]
fn an_invalid_scenario_is_refused_with_the_engines_reason() {
    let err = trace(
        &line_json(1, 5.0).replace("\"schema\": 1", "\"schema\": 2"),
        &opts(1000),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("schema 2"), "{err}");
}

#[test]
fn a_zero_step_is_refused() {
    let err = trace(&line_json(1, 5.0), &opts(0), &mut Vec::new()).unwrap_err();
    assert!(err.to_string().contains("every-ms"), "{err}");
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn arguments_default_to_the_files_seed_and_a_one_second_step() {
    let (path, o) = parse_args(&args(&["s.json"])).unwrap();
    assert_eq!(path, "s.json");
    assert_eq!(o, opts(1000));
}

#[test]
fn arguments_take_a_seed_and_a_step_in_any_order() {
    let (path, o) = parse_args(&args(&["--every-ms", "250", "-", "--seed", "9"])).unwrap();
    assert_eq!(path, "-");
    assert_eq!(
        o,
        TraceOptions {
            seed: Some(9),
            every_ms: 250
        }
    );
}

#[test]
fn bad_arguments_are_refused() {
    for bad in [
        &[][..],
        &["a.json", "b.json"],
        &["a.json", "--seed"],
        &["a.json", "--seed", "x"],
        &["a.json", "--every-ms", "-1"],
        &["a.json", "--frobnicate"],
    ] {
        assert!(parse_args(&args(bad)).is_err(), "{bad:?} was accepted");
    }
}

#[test]
fn the_binary_reads_a_scenario_from_stdin_and_prints_json_lines() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sandbox-trace"))
        .args(["-", "--every-ms", "2000"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(line_json(1, 4.0).as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(times(&lines), [2000, 4000]);
}

#[test]
fn the_binary_fails_with_a_reason_on_a_bad_file() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sandbox-trace"))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("not a valid scenario")
    );
}
