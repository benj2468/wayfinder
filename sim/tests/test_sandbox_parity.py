"""The same scenes through both engines, held to the same bands (design 56 §6).

The files are `libs/wayfinder-sandbox/tests/parity/*.json`, and that crate's
`tests/parity.rs` runs them through the browser sandbox's engine. A scene whose
`expect` says `signed` enrols every node in one mesh, as `Engine::signed` does
there."""

from __future__ import annotations

import json
from pathlib import Path
from statistics import mean

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.sandbox import parse
from wayfinder_sim.security import Mesh

SCENES = sorted(
    (
        Path(__file__).resolve().parents[2]
        / "libs"
        / "wayfinder-sandbox"
        / "tests"
        / "parity"
    ).glob("*.json")
)


def test_there_are_scenes():
    assert SCENES


@pytest.mark.parametrize("path", SCENES, ids=lambda p: p.stem)
def test_a_scene_lands_in_the_band_both_engines_share(path: Path):
    scene = json.loads(path.read_text())
    expect = scene["expect"]
    delivered, retries = [], []
    for seed in range(expect["seeds"]):
        # One root per seed, as `parity.rs` does: a signed MAC, and so the
        # OGM schedule, comes from the root.
        mesh = Mesh(root_seed=bytes([seed]) * 32) if expect.get("signed") else None
        run = parse({**scene["scenario"], "seed": seed}, mesh=mesh)
        run.run()
        sim = run.simulation
        radios = [sim.radio_stats(n) for n in sim.node_names]
        delivered.append(mean(f.delivery_ratio() for f in run.flows))
        retries.append(
            sum(r.retries for r in radios) / sum(r.tx_frames for r in radios)
        )
    for what, values in (("delivered", delivered), ("retries_per_frame", retries)):
        low, high = expect[what]
        assert low <= mean(values) <= high, what
