"""Pins what `sim/scenarios/fading_sweep.py` rests on: the two settings differ
only by the fading, and one field's run gives the three numbers it reports. The
sixty-field table in design 57 is the script's job."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

import random_field
from fading_sweep import RANGES, TRAFFIC, WATCH_FROM_S, run_field


def test_the_sweep_draws_random_fields_faded_ranges() -> None:
    """The design doc describes both by one set of ranges."""
    assert RANGES == random_field.FADED
    assert TRAFFIC.streams == (3, 3)


def test_one_field_is_measured_the_same_twice_and_differs_with_fading() -> None:
    end_s = WATCH_FROM_S + 5.0
    plain = run_field(1, False, end_s)
    faded = run_field(1, True, end_s)
    assert plain == run_field(1, False, end_s)
    assert plain != faded
    for outcome in (plain, faded):
        assert 0.0 < outcome.delivery <= 1.0
        assert outcome.changes_per_minute >= 0.0
        assert outcome.hop_diameter >= 1
