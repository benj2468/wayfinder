"""Pins `sim/scenarios/report_path_blame.py`: a radio on the reports' way back,
and not on the data's, drops the reports, over lossy links (design 46 §7.4)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from report_path_blame import run_one, table


def test_on_perfect_links_the_dropper_has_the_honest_hop_blamed():
    """The red-team case (`attack_insider_drops_delivery_reports`), seed 0."""
    run = run_one("drops reports", 0.0, "tick", 0)
    assert run.asymmetric
    assert run.blamed_after_s is not None
    assert run.after >= 0.99


def test_on_perfect_links_an_honest_relay_has_nobody_blamed():
    run = run_one("honest", 0.0, "tick", 0)
    assert run.asymmetric
    assert run.blamed_after_s is None
    assert run.after >= 0.99


def test_the_table_counts_only_runs_that_went_two_ways():
    runs = [run_one("honest", 0.0, "tick", 0), run_one("drops reports", 0.0, "tick", 0)]
    text = table(runs)
    assert "| tick | 0% | honest | 1 of 1 | 0 of 1 |" in text
    assert "| tick | 0% | drops reports | 1 of 1 | 1 of 1 |" in text


def test_on_a_lossy_link_the_false_alarm_can_move_the_data_onto_the_dropper():
    """Seed 1 at 5% loss, one of the runs the docstring counts as moved."""
    honest = run_one("honest", 0.05, "tick", 1)
    dropped = run_one("drops reports", 0.05, "tick", 1)
    assert honest.asymmetric and dropped.asymmetric
    assert honest.path == ("field", "good", "hq")
    assert dropped.path == ("field", "relay", "hq")
