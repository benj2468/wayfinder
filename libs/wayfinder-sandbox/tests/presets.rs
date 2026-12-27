//! Design 42 §3.4: the presets the sandbox page opens with. Each one is a
//! scenario file under `www/sim/sandbox/presets/`, and each tells one story a
//! first-time visitor sees by pressing Run. These tests run every preset
//! through the engine and check that the story actually happens, so a router
//! change that breaks one fails here rather than on the page.
//!
//! The page has a seed box, so a visitor will not only ever see the file's
//! seed. Where a story holds on every seed it is checked on seeds 0-9; where
//! it depends on the seed (which relay the stream happens to use), the file's
//! seed is pinned to one where it holds, and the other seeds are bounded.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use wayfinder_sandbox::Engine;
use wayfinder_sandbox::Scenario;
use wayfinder_sandbox::Snapshot;

/// Every preset the page offers, by file stem. "Blank" is not here: it is
/// phase 4's editor's starting point, and a read-only page has no use for an
/// empty field.
const PRESETS: [&str; 3] = ["kill-a-relay", "jam-the-gateway", "line-of-relays"];

/// The seeds the seed-box checks run over.
const SEEDS: std::ops::Range<u64> = 0..10;

fn preset_path(stem: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../www/sim/sandbox/presets")
        .join(format!("{stem}.json"))
}

fn preset(stem: &str) -> Scenario {
    let path = preset_path(stem);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{stem}: not a scenario: {e}"))
}

fn engine(scenario: &Scenario, seed: u64) -> Engine {
    let mut s = scenario.clone();
    s.seed = seed;
    Engine::new(&s).expect("a preset validates")
}

/// Run to `t_s` and take a snapshot there.
fn at(engine: &mut Engine, t_s: u64) -> Snapshot {
    engine.run_until(t_s * 1000);
    engine.snapshot()
}

/// Share of the packets stream 0 sent between two snapshots that arrived by
/// the later one.
fn delivery(before: &Snapshot, after: &Snapshot) -> f64 {
    let sent = after.streams[0].sent - before.streams[0].sent;
    let got = after.streams[0].delivered - before.streams[0].delivered;
    assert!(sent > 0, "nothing sent in the window");
    got as f64 / sent as f64
}

fn path(snap: &Snapshot) -> Vec<String> {
    snap.streams[0].path.clone().unwrap_or_default()
}

fn index_of(snap: &Snapshot, name: &str) -> usize {
    snap.nodes.iter().position(|n| n.name == name).unwrap()
}

/// One second per snapshot from `from_s` to `to_s` inclusive.
fn trace(engine: &mut Engine, from_s: u64, to_s: u64) -> Vec<Snapshot> {
    (from_s..=to_s).map(|t| at(engine, t)).collect()
}

/// The first second `t` in `snaps` (which start at `from_s`) from which the
/// next 2 s delivered at least 95%: `failover.py`'s "delivery sustained"
/// rule.
fn sustained_from(snaps: &[Snapshot], from_s: u64) -> Option<u64> {
    snaps
        .windows(3)
        .position(|w| delivery(&w[0], &w[2]) >= 0.95)
        .map(|i| from_s + i as u64)
}

#[test]
fn every_preset_is_a_valid_scenario_with_one_stream() {
    for stem in PRESETS {
        let s = preset(stem);
        Engine::new(&s).unwrap_or_else(|e| panic!("{stem}: {}", e.0));
        assert_eq!(
            s.streams.len(),
            1,
            "{stem}: the page charts one stream per preset"
        );
    }
}

#[test]
fn every_preset_names_its_transmit_delay() {
    // Design 50 §3.2: the presets set `tx_delay_ms` rather than lean on the
    // default, so a change to the default cannot move what the page shows.
    for stem in PRESETS {
        let text = std::fs::read_to_string(preset_path(stem)).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(
            doc["radio"]["tx_delay_ms"].is_number(),
            "{stem}: the radio names no tx_delay_ms"
        );
    }
}

/// Design 50 §5: on §1's grid (the kill-a-relay preset's 12 nodes at 1 Mb/s
/// with a 600 m range, so each hears only its row and column neighbours,
/// routers only, 30 s), the worst of seeds 0-7 collides at most 3 times as
/// often as the best. On a tick grid the count was a draw of boot phases:
/// 4 to 942 over the same seeds; under arrival timing it is 611 to 732. (§5
/// bounds the worst by the median; the best is stricter, and the two engines
/// share one rule with `test_transmit_timing.py`.)
#[test]
fn on_the_grid_no_seed_collides_far_more_than_another() {
    let mut grid = preset("kill-a-relay");
    grid.duration_s = 30.0;
    grid.radio.bitrate_bps = 1e6;
    // The preset's 700 m reaches the diagonal neighbour (636 m); §1's grid
    // does not.
    grid.radio.max_range_m = 600.0;
    grid.streams.clear();
    grid.events.clear();
    let mut collisions: Vec<u64> = (0..8)
        .map(|seed| {
            let mut e = engine(&grid, seed);
            at(&mut e, 30).nodes.iter().map(|n| n.collisions).sum()
        })
        .collect();
    collisions.sort_unstable();
    assert!(
        collisions[0] > 0 && collisions[7] <= 3 * collisions[0],
        "collisions by seed, sorted: {collisions:?}"
    );
}

/// The default preset: the lab's failover grid (`sim/scenarios/failover.py`),
/// with `n12`, the team's diagonal neighbour, powered off at 60 s and
/// rebooted at 120 s.
mod kill_a_relay {
    use super::*;

    const VICTIM: &str = "n12";
    const KILL_S: u64 = 60;
    const REVIVE_S: u64 = 120;

    #[test]
    fn on_its_own_seed_the_killed_relay_carries_the_stream() {
        let s = preset("kill-a-relay");
        let mut e = engine(&s, s.seed);
        let before = at(&mut e, KILL_S - 10);
        let just_before = at(&mut e, KILL_S - 1);
        // The path the lab's own run kills too (`failover.py`, `SHOWCASE_SEED`).
        assert_eq!(
            path(&just_before),
            ["team", VICTIM, "n01", "hq"],
            "the stream does not use {VICTIM} at the kill"
        );
        assert!(
            delivery(&before, &just_before) >= 0.95,
            "the stream is not healthy before the kill"
        );
    }

    #[test]
    fn on_its_own_seed_delivery_drops_then_recovers_around_the_dead_relay() {
        let s = preset("kill-a-relay");
        let mut e = engine(&s, s.seed);
        at(&mut e, KILL_S);
        let snaps = trace(&mut e, KILL_S, REVIVE_S);
        let back = sustained_from(&snaps, KILL_S).expect("delivery never recovers");
        assert!(
            back > KILL_S,
            "the kill costs nothing, so the page shows no outage"
        );
        let after = &snaps[(back - KILL_S) as usize];
        let end = snaps.last().unwrap();
        assert!(
            delivery(after, end) >= 0.95,
            "the reroute does not hold until the revive"
        );
        assert!(
            !path(end).iter().any(|h| h == VICTIM),
            "the stream still names the dead relay: {:?}",
            path(end)
        );
    }

    #[test]
    fn on_every_seed_a_kill_of_the_relay_in_use_is_healed_before_the_revive() {
        let s = preset("kill-a-relay");
        let mut on_path = 0;
        for seed in SEEDS {
            let mut e = engine(&s, seed);
            let used = path(&at(&mut e, KILL_S - 1)).iter().any(|h| h == VICTIM);
            if !used {
                continue;
            }
            on_path += 1;
            at(&mut e, KILL_S);
            let snaps = trace(&mut e, KILL_S, REVIVE_S);
            assert!(
                sustained_from(&snaps, KILL_S).is_some(),
                "seed {seed}: the stream never recovers from losing {VICTIM}"
            );
        }
        // On a seed where the stream goes another way the kill is a bystander.
        // The page says so; this bounds how often a visitor meets that. The
        // team's three neighbours are about equally good, and since nodes wait
        // before they re-flood (design 61) none of them wins by being first:
        // over seeds 0-79 the victim carries the stream on 53 (at 78cec435,
        // with design 47 §11's hold on the advertised next hop). These ten are a
        // small draw from that, so the bound only keeps the loop above busy.
        assert!(
            on_path >= 2,
            "{VICTIM} carries the stream on only {on_path} of 10 seeds"
        );
    }

    #[test]
    fn the_rebooted_relay_rejoins() {
        let s = preset("kill-a-relay");
        let mut e = engine(&s, s.seed);
        let end = at(&mut e, s.duration_s as u64);
        let victim = &end.nodes[index_of(&end, VICTIM)];
        assert!(victim.up);
        assert!(victim.neighbours > 0, "the rebooted relay relearned nobody");
    }
}

/// The failover grid with a jammer beside the gateway (`hq`) from 60 s to
/// 120 s. No route goes around a gateway that cannot hear: delivery stops
/// while the jammer is on and comes back when it stops, and the rest of the
/// mesh keeps its links throughout.
mod jam_the_gateway {
    use super::*;

    #[test]
    fn delivery_stops_only_while_the_jammer_is_on() {
        let s = preset("jam-the-gateway");
        let j = &s.jammers[0];
        let (on, off) = (j.on_s as u64, j.off_s.expect("the jammer stops") as u64);
        for seed in SEEDS {
            let mut e = engine(&s, seed);
            let pre_a = at(&mut e, on - 10);
            let pre_b = at(&mut e, on);
            let jam_a = at(&mut e, on + 5);
            let jam_b = at(&mut e, off);
            let post_a = at(&mut e, off + 10);
            let post_b = at(&mut e, s.duration_s as u64);
            assert!(
                delivery(&pre_a, &pre_b) >= 0.95,
                "seed {seed}: unhealthy before"
            );
            assert!(
                delivery(&jam_a, &jam_b) <= 0.05,
                "seed {seed}: the jam leaks"
            );
            assert!(
                delivery(&post_a, &post_b) >= 0.95,
                "seed {seed}: no recovery"
            );
        }
    }

    /// The two radios next to hq hear the jammer as well, and now and then
    /// one loses its last neighbour for a few seconds (at most 8 of the 60 on
    /// 40 seeds), so what is judged is the whole jam and not one moment.
    #[test]
    fn the_jammer_cuts_the_gateway_and_no_one_else() {
        let s = preset("jam-the-gateway");
        let j = &s.jammers[0];
        let (on, off) = (j.on_s as u64, j.off_s.expect("the jammer stops") as u64);
        for seed in SEEDS {
            let mut e = engine(&s, seed);
            let mut alone_s = vec![0; s.nodes.len()];
            for t in on + 1..off {
                let snap = at(&mut e, t);
                for (alone_s, n) in alone_s.iter_mut().zip(&snap.nodes) {
                    *alone_s += u64::from(n.neighbours == 0);
                    if n.name == "hq" && t == (on + off) / 2 {
                        assert_eq!(n.neighbours, 0, "seed {seed}: hq still hears someone");
                    }
                }
            }
            for (n, alone_s) in s.nodes.iter().zip(alone_s) {
                assert!(
                    n.name == "hq" || alone_s <= (off - on) / 4,
                    "seed {seed}: {} is cut off too, for {alone_s} s",
                    n.name
                );
            }
        }
    }
}

/// Six radios in a line, each hearing only the next: one way through. The
/// middle relay `r2` is killed at 30 s and rebooted at 60 s. Unlike the grid,
/// nothing can route around it, so the outage lasts exactly as long as the
/// relay is down.
mod line_of_relays {
    use super::*;

    const KILL_S: u64 = 30;
    const REVIVE_S: u64 = 60;

    #[test]
    fn the_stream_walks_every_relay() {
        let s = preset("line-of-relays");
        let names: Vec<String> = s.nodes.iter().map(|n| n.name.clone()).collect();
        for seed in SEEDS {
            let mut e = engine(&s, seed);
            let p = path(&at(&mut e, KILL_S - 1));
            let mut want = names.clone();
            if p.first() != want.first() {
                want.reverse();
            }
            assert_eq!(p, want, "seed {seed}: the stream skips or detours a relay");
        }
    }

    #[test]
    fn nothing_arrives_while_the_middle_relay_is_down_and_all_of_it_after() {
        let s = preset("line-of-relays");
        for seed in SEEDS {
            let mut e = engine(&s, seed);
            let pre_a = at(&mut e, 10);
            let pre_b = at(&mut e, KILL_S);
            let out_a = at(&mut e, KILL_S + 1);
            let out_b = at(&mut e, REVIVE_S);
            let snaps = trace(&mut e, REVIVE_S, s.duration_s as u64);
            assert!(
                delivery(&pre_a, &pre_b) >= 0.95,
                "seed {seed}: unhealthy before"
            );
            assert_eq!(
                delivery(&out_a, &out_b),
                0.0,
                "seed {seed}: a packet got around"
            );
            let back = sustained_from(&snaps, REVIVE_S)
                .unwrap_or_else(|| panic!("seed {seed}: no recovery after the reboot"));
            assert!(
                back <= REVIVE_S + 5,
                "seed {seed}: the rebooted relay took {} s to carry traffic",
                back - REVIVE_S
            );
        }
    }
}
