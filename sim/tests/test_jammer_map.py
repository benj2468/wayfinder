"""Pins what `sim/scenarios/jammer_map.py` claims: jamming is receiver-side,
so a weak jammer only matters beside HQ, and a stronger one denies a wider
radius."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from jammer_map import run_position


def test_the_map_runs_under_arrival_timing():
    """Design 50 §4: the grid is failover's, which already runs arrival timing
    at the 10 ms default delay, and this map moves with it."""
    from jammer_map import build_simulation

    sim = build_simulation(0)
    assert sim.timing == "arrival"
    assert {link.tx_delay_s for link in sim._links} == {0.010}


def test_no_jammer_delivers():
    assert run_position(None, None, 0.0).delivered > 0.98


def test_a_weak_jammer_hurts_only_beside_hq():
    assert run_position(0.0, 0.0, 5.0).delivered < 0.2
    assert run_position(1350.0, 900.0, 5.0).delivered > 0.9


def test_a_stronger_jammer_reaches_further():
    spot = (450.0, 450.0)
    assert run_position(*spot, 20.0).delivered < run_position(*spot, 5.0).delivered


def _seed_maps(seed: int, strong_bad: int, reach_m: float):
    from jammer_map import JamRun, SeedMaps

    def cell(x: float, delivered: float, power: float) -> JamRun:
        return JamRun(x=x, y=0.0, power_dbm=power, delivered=delivered, before=1.0)

    strong = [cell(0.0, 0.0, 20.0), cell(reach_m, 0.1, 20.0)]
    strong += [cell(150.0, 0.2, 20.0)] * (strong_bad - 2)
    strong += [cell(1500.0, 0.9, 20.0)] * (10 - strong_bad)
    weak = [cell(0.0, 0.1, 5.0)] + [cell(1500.0, 1.0, 5.0)] * 9
    return SeedMaps(
        seed=seed, baseline=cell(0.0, 1.0, 0.0), maps={5.0: weak, 20.0: strong}
    )


def test_the_headlines_quote_the_median_run_and_the_range_over_seeds():
    """wf-t3q6: one run per cell on one seed published a count another OGM
    schedule could move, so the page quotes the median seed's map and the
    range over every seed."""
    from jammer_map import showcase

    runs = [_seed_maps(0, 3, 600.0), _seed_maps(1, 5, 900.0), _seed_maps(2, 4, 750.0)]
    page = showcase(runs)
    strong = page.headlines[1]
    assert strong.value == "4 of 10"
    assert "3–5" in strong.detail and "3 runs" in strong.detail
    assert page.headlines[2].value == "750 m"
    assert "600–900 m" in page.headlines[2].detail
