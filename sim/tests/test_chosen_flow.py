"""Pins `sim/scenarios/chosen_flow.py`: a relay that takes one flow off an
honest relay by dropping its reports, on the router that leaves a failing next
hop (design 71 §5, "Taking a chosen flow")."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from chosen_flow import run_one

SHORT_S = 150.0


def test_without_tracking_the_flow_stays_on_the_better_relay():
    run = run_one("waits, drops 4 of 8", False, "arrival", 0, to_s=SHORT_S)
    assert run.through_m == 0.0
    assert run.delivered == 1.0
    assert not run.alarmed_n


def test_an_attacker_that_drops_nothing_takes_the_flow_and_costs_nothing():
    run = run_one("waits, drops none", True, "arrival", 0, to_s=SHORT_S)
    assert run.alarmed_n
    assert run.through_m > 0.5
    assert run.delivered == 1.0


def test_dropping_by_number_takes_the_flow_and_its_data():
    """The price of the rule: the honest relay is blamed, and the attacker
    carries the flow while dropping half of what it carries."""
    run = run_one("waits, drops 4 of 8", True, "arrival", 0, to_s=SHORT_S)
    assert run.alarmed_n
    assert run.through_m > 0.5
    assert run.delivered < 0.8


def test_while_the_attackers_alarm_is_up_the_flow_avoids_it():
    """#652: an alarm on M sends S's flow elsewhere for as long as it is up."""
    run = run_one("drops all", True, "arrival", 0, to_s=SHORT_S)
    assert run.m_alarm_up > 0.5
    assert run.through_m_while_m_alarmed < 0.05
