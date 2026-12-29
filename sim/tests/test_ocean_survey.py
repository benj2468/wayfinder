"""Pins what `sim/scenarios/ocean_survey.py` shows, on one seed. The averages
over twenty are the script's job."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from ocean_survey import (
    ONE_BUOY,
    ONE_MESH,
    SUBS,
    TWO_BUOYS,
    Outcome,
    build,
    build_sea,
    paths,
    run_survey,
)
from wayfinder_sim.mobility import Vec3


@pytest.fixture(scope="module")
def outcomes() -> dict[str, Outcome]:
    return {layout: run_survey(layout, 1) for layout in (ONE_MESH, ONE_BUOY, TWO_BUOYS)}


def test_the_farthest_sub_needs_another_to_relay_for_it():
    modem, _ = build_sea()
    buoy = Vec3(3600.0, 0.0, 1.0)
    for seed in range(20):
        places = paths(seed)
        near, far = (places[s].position(0.0) for s in (SUBS[0], SUBS[-1]))
        assert modem.average_delivery(near, buoy) > 0.99
        assert modem.average_delivery(far, buoy) < 0.05


def test_the_airs_adverts_crowd_out_a_mesh_that_spans_the_water(outcomes):
    assert outcomes[ONE_MESH].adverts_airtime > 0.3
    assert outcomes[TWO_BUOYS].adverts_airtime < 0.05
    assert outcomes[ONE_MESH].readings_before < 0.5
    assert outcomes[TWO_BUOYS].readings_before > 0.75


def test_a_second_buoy_keeps_both_directions_going(outcomes):
    alone, pair = outcomes[ONE_BUOY], outcomes[TWO_BUOYS]
    assert alone.readings_before > 0.75
    assert alone.readings_after == alone.commands_after == 0.0
    assert pair.readings_after > 0.75
    assert pair.commands_after > 0.6


def test_the_joined_meshes_know_nothing_of_each_other():
    sim, _ = build(TWO_BUOYS, 0)
    sim.run(until_s=300.0, sample_interval_ms=60_000)
    assert sim.has_route("base", "drone-6")
    assert not any(sim.has_route("base", sub) for sub in SUBS)
