//! Design 56 §6: the same scenes through both engines, held to the same bands.
//!
//! Each file under `tests/parity/` is a scenario, and the share of packets
//! delivered and of transmissions that were retries (means over its seeds)
//! that either engine must land in. `sim/tests/test_sandbox_parity.py` runs the
//! same files through the Python simulator. The two draw from different random
//! streams, so the bands are as wide as ten seeds need, and no wider: a rule
//! ported wrongly moves the retries first.
//!
//! A scene whose `expect` says `signed` runs with every node enrolled in one
//! mesh ([`Engine::signed`] here, `sandbox.parse(mesh=…)` there). The flag
//! sits in `expect`, not in the scenario, because a scenario must not carry
//! the secret. Each seed is its own mesh, whose root is the seed repeated.
//! The two engines derive their keys differently, which the bands absorb as
//! they absorb the random streams.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use serde::Deserialize;
use wayfinder_sandbox::Engine;
use wayfinder_sandbox::Scenario;

#[derive(Deserialize)]
struct Scene {
    expect: Expect,
    scenario: Scenario,
}

#[derive(Deserialize)]
struct Expect {
    seeds: u64,
    #[serde(default)]
    signed: bool,
    delivered: [f64; 2],
    retries_per_frame: [f64; 2],
}

fn check(name: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/parity/{name}.json"));
    let mut scene: Scene = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut delivered, mut retries) = (0.0, 0.0);
    for seed in 0..scene.expect.seeds {
        scene.scenario.seed = seed;
        let mut engine = if scene.expect.signed {
            // A signed node's MAC comes from the secret, and a router's OGM
            // schedule from its MAC: one secret for every seed would run them
            // all on one schedule. Seeds stay below 256.
            Engine::signed(&scene.scenario, &[seed as u8; 32]).unwrap()
        } else {
            Engine::new(&scene.scenario).unwrap()
        };
        engine.run_until(engine.end_ms());
        let end = engine.snapshot();
        delivered += end
            .streams
            .iter()
            .map(|s| s.delivered as f64 / s.sent as f64)
            .sum::<f64>()
            / end.streams.len() as f64;
        retries += end.nodes.iter().map(|n| n.retries).sum::<u64>() as f64
            / end.nodes.iter().map(|n| n.tx_frames).sum::<u64>() as f64;
    }
    let seeds = scene.expect.seeds as f64;
    for (what, mean, [lo, hi]) in [
        ("delivered", delivered / seeds, scene.expect.delivered),
        (
            "retries_per_frame",
            retries / seeds,
            scene.expect.retries_per_frame,
        ),
    ] {
        assert!(
            (lo..=hi).contains(&mean),
            "{name}: {what} is {mean:.3}, outside {lo}..={hi}"
        );
    }
}

macro_rules! scenes {
    ($($test:ident => $file:literal),* $(,)?) => {
        $(#[test] fn $test() { check($file); })*

        #[test]
        fn every_scene_is_run() {
            let mut files: Vec<String> =
                std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/parity"))
                    .unwrap()
                    .map(|f| f.unwrap().path().file_stem().unwrap().to_str().unwrap().to_owned())
                    .collect();
            files.sort();
            assert_eq!(files, [$($file),*]);
        }
    };
}

scenes! {
    the_failover_preset_signed => "failover-signed",
    a_grid => "grid",
    hidden_senders => "hidden-senders",
    a_jammed_pair => "jammed",
    a_two_way_pair => "two-way",
    a_two_way_pair_that_does_not_listen => "two-way-deaf",
    a_two_way_pair_by_esp_nows_rules => "two-way-esp-now",
}
