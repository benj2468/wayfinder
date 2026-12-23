//! Signed runs and attacker radios: what the attack game's bots play against
//! (`Engine::signed`, `Engine::add_attacker`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use wayfinder_sandbox::Engine;
use wayfinder_sandbox::Heard;
use wayfinder_sandbox::Scenario;

const SECRET: [u8; 32] = [7; 32];
/// Byte offsets in a frame: the link header's source address, the BATMAN
/// packet type after its EtherType, and an OGM's time to live, sequence number
/// and originator.
const SRC: std::ops::Range<usize> = 6..12;
const PACKET_TYPE: usize = 14;
const TTL: usize = 16;
const SEQNO: std::ops::Range<usize> = 18..22;
const ORIG: std::ops::Range<usize> = 22..28;
/// `BatmanPacketType::Ogm`.
const PACKET_OGM: u8 = 1;

/// Three nodes on a line, 200 m apart, a stream end to end from 4 s, on a
/// radio that reaches 300 m. `b` is off from 10 s to 11 s.
fn line(seed: u64) -> Scenario {
    Scenario::from_json(&format!(
        r#"{{
  "schema": 1, "seed": {seed}, "duration_s": 20,
  "radio": {{ "tx_power_dbm": 20, "max_range_m": 300, "freq_hz": 2.4e9,
             "bitrate_bps": 1000000, "capture_db": 6 }},
  "router": {{ "trickle_ms": [200, 2000], "keepalive_ms": null }},
  "nodes": [ {{ "name": "a", "x": 0, "y": 0 }},
             {{ "name": "b", "x": 200, "y": 0 }},
             {{ "name": "c", "x": 400, "y": 0 }} ],
  "streams": [ {{ "src": "a", "dst": "c", "rate_hz": 10, "start_s": 4 }} ],
  "events": [ {{ "at_s": 10, "kill": "b" }}, {{ "at_s": 11, "revive": "b" }} ]
}}"#
    ))
    .unwrap()
}

fn delivered(engine: &Engine) -> u64 {
    engine.snapshot().streams[0].delivered
}

fn sources(heard: &[Heard]) -> BTreeSet<Vec<u8>> {
    heard.iter().map(|h| h.frame[SRC].to_vec()).collect()
}

/// Everything an attacker at `(x, 50)` hears in `ms` of a run.
fn hear(mut engine: Engine, x: f64, ms: u64) -> Vec<Heard> {
    let a = engine.add_attacker(x, 50.0, 20.0).unwrap();
    engine.run_until(ms);
    engine.take_heard(a)
}

#[test]
fn a_signed_mesh_carries_its_streams_through_a_reboot() {
    let mut engine = Engine::signed(&line(1), &SECRET).unwrap();
    engine.run_until(10_000);
    let before = delivered(&engine);
    assert!(before >= 50, "{before} of 60 before the kill");
    engine.run_until(20_000);
    let after = delivered(&engine) - before;
    assert!(after >= 50, "{after} of 100 with b off for 1 s");
}

/// The seed drives a generator that can be run backwards from draws a listener
/// can observe, so no key may depend on it.
#[test]
fn identities_come_from_the_secret_and_never_from_the_seed() {
    let macs = |seed, secret: [u8; 32]| {
        let engine = Engine::signed(&line(seed), &secret).unwrap();
        sources(&hear(engine, 200.0, 3_000))
    };
    let ours = macs(1, SECRET);
    assert_eq!(ours.len(), 3, "heard {ours:02x?}");
    assert_eq!(macs(2, SECRET), ours);
    assert!(macs(1, [8; 32]).is_disjoint(&ours));
}

/// An attacker that only listens must score nothing.
#[test]
fn listening_leaves_a_run_exactly_as_it_was() {
    let mut alone = Engine::signed(&line(1), &SECRET).unwrap();
    alone.run_until(alone.end_ms());

    let mut watched = Engine::signed(&line(1), &SECRET).unwrap();
    let a = watched.add_attacker(200.0, 50.0, 20.0).unwrap();
    for t in (0..=20_000).step_by(20) {
        watched.run_until(t);
        watched
            .move_attacker(a, 200.0 + t as f64 / 1000.0, 50.0)
            .unwrap();
    }
    assert!(!watched.take_heard(a).is_empty());
    assert_eq!(watched.snapshot(), alone.snapshot());
}

#[test]
fn an_attacker_hears_only_what_is_in_range_of_where_it_stands() {
    let mut engine = Engine::new(&line(1)).unwrap();
    // 350 m past `c`, out of everybody's range.
    let a = engine.add_attacker(750.0, 0.0, 20.0).unwrap();
    engine.run_until(3_000);
    assert_eq!(engine.take_heard(a), []);
    // In range of `c` alone.
    engine.move_attacker(a, 650.0, 0.0).unwrap();
    engine.run_until(6_000);
    assert_eq!(sources(&engine.take_heard(a)).len(), 1);
    assert_eq!(engine.take_heard(a), [], "the same frames twice");
}

#[test]
fn a_jammer_stops_the_relay_and_is_deaf_meanwhile() {
    let mut engine = Engine::signed(&line(1), &SECRET).unwrap();
    let a = engine.add_attacker(200.0, 10.0, 20.0).unwrap();
    engine.run_until(6_000);
    let before = delivered(&engine);
    engine.take_heard(a);
    assert!(engine.attacker_jam(a, 2_000_000));
    assert!(!engine.attacker_jam(a, 1), "a busy radio took a second job");
    assert_eq!(engine.attacker_send(a, &[0xff; 20]), None);
    engine.run_until(8_000);
    assert!(delivered(&engine) - before <= 1);
    assert_eq!(engine.take_heard(a), []);
    // And it is over when it said it would be.
    engine.run_until(9_900);
    assert!(delivered(&engine) - before >= 10);
    assert!(!engine.take_heard(a).is_empty());
}

/// An address no node has.
const NOBODY: [u8; 6] = [2, 0, 0, 0, 0, 99];

/// Play a node that does not exist: pass on each OGM heard straight from its
/// originator, so that they take the link to be two-way, then send an OGM of
/// its own, copied from theirs. Returns how many frames pass that one on.
fn relays_of_a_forged_originator(mut engine: Engine) -> usize {
    let a = engine.add_attacker(200.0, 50.0, 20.0).unwrap();
    let mut relays = 0;
    for seqno in 1..=45u32 {
        let start_ms = u64::from(seqno) * 200;
        engine.run_until(start_ms);
        let heard = engine.take_heard(a);
        relays += heard
            .iter()
            .filter(|h| h.frame.get(ORIG) == Some(&NOBODY))
            .count();
        let ogms = heard
            .into_iter()
            .map(|h| h.frame)
            .filter(|f| f[PACKET_TYPE] == PACKET_OGM && f[SRC] == f[ORIG]);
        let mut forged = None;
        for (i, mut ogm) in (1..).zip(ogms) {
            ogm[SRC].copy_from_slice(&NOBODY);
            ogm[TTL] -= 1;
            assert!(engine.attacker_send(a, &ogm).is_some());
            engine.run_until(start_ms + i * 10);
            ogm[TTL] += 1;
            ogm[ORIG].copy_from_slice(&NOBODY);
            ogm[SEQNO].copy_from_slice(&seqno.to_be_bytes());
            forged = Some(ogm);
        }
        if let Some(ogm) = forged {
            assert!(engine.attacker_send(a, &ogm).is_some());
        }
    }
    relays
}

#[test]
fn only_a_signed_mesh_refuses_a_forged_originator() {
    let open = relays_of_a_forged_originator(Engine::new(&line(1)).unwrap());
    assert!(open >= 10, "relayed {open}");
    let signed = Engine::signed(&line(1), &SECRET).unwrap();
    assert_eq!(relays_of_a_forged_originator(signed), 0);
}

#[test]
fn a_frame_no_link_carries_is_not_sent_and_junk_harms_nobody() {
    let mut engine = Engine::signed(&line(1), &SECRET).unwrap();
    let a = engine.add_attacker(200.0, 50.0, 20.0).unwrap();
    assert_eq!(engine.attacker_send(a, &[]), None);
    assert_eq!(engine.attacker_send(a, &[0; 2049]), None);
    assert_eq!(engine.attacker_send(a + 1, &[0; 20]), None);
    // 8 µs a byte at 1 Mbit/s.
    assert_eq!(engine.attacker_send(a, &[0xff; 5]), Some(40));
    engine.run_until(5_000);
    assert!(engine.attacker_send(a, &[0xff; 2048]).is_some());
    engine.run_until(9_000);
    assert!(delivered(&engine) > 40);
}

#[test]
fn an_attacker_nowhere_is_refused() {
    let mut engine = Engine::new(&line(1)).unwrap();
    assert!(engine.add_attacker(f64::NAN, 0.0, 20.0).is_err());
    assert!(engine.add_attacker(0.0, 0.0, 61.0).is_err());
    let a = engine.add_attacker(0.0, 0.0, 20.0).unwrap();
    assert!(engine.move_attacker(a, 0.0, f64::INFINITY).is_err());
    assert!(engine.move_attacker(a + 1, 0.0, 0.0).is_err());
    for _ in 1..8 {
        engine.add_attacker(0.0, 0.0, 20.0).unwrap();
    }
    assert!(engine.add_attacker(0.0, 0.0, 20.0).is_err());
}

/// A jam of no time is refused, and asking for one over and over leaves the
/// run as an attacker that only listens would.
#[test]
fn a_jam_of_no_time_is_refused_and_jams_nothing() {
    let listening = {
        let mut engine = Engine::new(&line(1)).unwrap();
        engine.add_attacker(200.0, 50.0, 20.0).unwrap();
        engine.run_until(9_000);
        delivered(&engine)
    };
    let mut engine = Engine::new(&line(1)).unwrap();
    let a = engine.add_attacker(200.0, 50.0, 20.0).unwrap();
    for ms in 0..9_000 {
        engine.run_until(ms);
        assert!(!engine.attacker_jam(a, 0), "a jam of no time at {ms} ms");
    }
    engine.run_until(9_000);
    assert_eq!(delivered(&engine), listening);
    assert!(engine.attacker_jam(a, 1), "the radio was left busy");
}
