"""Pins `sim/scenarios/failing_fields.py`: design 71's random fields on the
built router, with tracking off and on."""

from __future__ import annotations

import functools
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from failing_fields import run_one

SEED = 2
"""`test_delivery_rank_shadow.py`'s field: its busiest relay carries most of
the traffic."""
SHORT_S = 60.0


@functools.cache
def _drops_data(tracked: bool):
    return run_one(1, "drops data", tracked, "arrival", SEED, to_s=SHORT_S)


def test_without_tracking_no_source_raises_an_alarm():
    run = _drops_data(False)
    assert run.alarmed_captured == 0
    assert run.alarmed_honest == 0


def test_with_tracking_a_source_names_the_relay_that_drops_its_data():
    assert _drops_data(True).alarmed_captured >= 1


def test_with_tracking_sources_leave_the_relay_that_drops_their_data():
    assert _drops_data(True).delivered_early > _drops_data(False).delivered_early


def test_every_packet_is_sent_at_least_once():
    run = _drops_data(True)
    assert run.sends_per_packet >= 1.0
    assert 0.0 <= run.looped <= 1.0
