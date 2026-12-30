"""Pins `sim/scenarios/moving_delivery.py`: how the fields it compares differ,
and that two routers are compared field by field."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from moving_delivery import (
    KINDS,
    START_S,
    Outcome,
    change,
    load,
    run_field,
    save,
)
from wayfinder_sim.randomise import draw_field


def _outcome(delivered: float, looped: float = 0.0) -> Outcome:
    return Outcome(delivered=delivered, looped=looped, sends=100)


def test_a_moving_kind_moves_every_radio_and_a_still_one_none() -> None:
    for seed in range(3):
        for kind in ("moving", "deep moving"):
            field = draw_field(seed, KINDS[kind])
            assert field.mobile_count == field.node_count
        for kind in ("still", "deep still"):
            assert draw_field(seed, KINDS[kind]).mobile_count == 0


def test_a_field_is_measured_the_same_twice() -> None:
    first = run_field(1, "moving", START_S + 5.0)
    assert first == run_field(1, "moving", START_S + 5.0)
    assert 0.0 < first.delivered <= 1.0
    assert 0.0 <= first.looped <= 1.0
    assert first.sends > 0


def test_a_change_is_the_mean_over_fields_in_points() -> None:
    before = {seed: _outcome(0.1 * seed) for seed in range(8)}
    after = {seed: _outcome(0.1 * seed + 0.02) for seed in range(8)}
    # The fields differ by up to 70 points, the pairs never: no spread is left.
    assert change(before, after, "delivered") == pytest.approx((2.0, 2.0, 2.0))
    assert change(before, after, "looped") == (0.0, 0.0, 0.0)


def test_two_runs_over_different_fields_are_not_compared() -> None:
    with pytest.raises(ValueError, match="same fields"):
        change({1: _outcome(0.5)}, {2: _outcome(0.5)}, "delivered")


def test_a_saved_run_reads_back_the_same(tmp_path: Path) -> None:
    runs = {"still": {3: _outcome(0.5, 0.25)}, "moving": {3: _outcome(1.0)}}
    save(runs, tmp_path / "router.json")
    assert load(tmp_path / "router.json") == runs
