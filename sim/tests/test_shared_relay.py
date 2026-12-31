"""Pins `sim/scenarios/shared_relay.py`: senders whose only way out is one
relay, on the router that leaves a failing next hop (design 71 §4, §5)."""

from __future__ import annotations

import functools
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from shared_relay import run_one

SHORT_S = 60.0


def test_without_tracking_every_packet_goes_straight_through_the_relay():
    run = run_one(3, "reports lost", False, "arrival", 0, to_s=SHORT_S)
    assert run.alarmed == 0
    assert run.delivered == 1.0
    assert run.sends_per_packet == 2.0


def test_lost_reports_cost_radio_sends_and_no_data():
    """Every sender reads the relay as failing and tries the others, which all
    lead back to it."""
    run = run_one(3, "reports lost", True, "arrival", 0, to_s=SHORT_S)
    assert run.alarmed == 3
    assert run.delivered == 1.0
    assert run.sends_per_packet > 2.05


def test_under_tick_timing_the_senders_stay_on_the_failing_relay():
    """Re-floods are not paced there, so the relay's advert always comes
    first and the bound of design 47 holds each sender on it (design 71 §11)."""
    run = run_one(3, "reports lost", True, "tick", 0, to_s=SHORT_S)
    assert run.alarmed == 3
    assert run.sends_per_packet == 2.0


@functools.cache
def _lossy_relay_run():
    # Seed 0: since a number waits for a neighbour that carries data (#643),
    # seed 2 no longer loops before 90 s, but seeds 0 and 1 still do by 150 s.
    return run_one(5, "lossy relay", True, "arrival", 0, to_s=90.0)


def test_every_sender_behind_a_lossy_relay_marks_it_failing():
    """The guard has engaged in the run the loop test below reads, so that
    test fails on the loop alone."""
    assert _lossy_relay_run().alarmed == 5


@pytest.mark.known_bug("wf-zs1n")
def test_senders_behind_a_lossy_relay_do_not_loop():
    assert _lossy_relay_run().looped == 0.0
