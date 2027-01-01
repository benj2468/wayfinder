"""Pins `sim/scenarios/report_path_blame.py`: a radio on the reports' way back,
and not on the data's, drops the reports, over lossy links (design 46 §7.4)."""

from __future__ import annotations

import statistics
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from report_path_blame import ALARM_POLL_S, ONSET_S, STREAM_END_S, run_one, table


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


def test_on_perfect_links_the_data_never_goes_through_relay_in_either_arm():
    for arm in ("honest", "drops reports"):
        run = run_one(arm, 0.0, "tick", 0)
        assert run.via_relay == 0.0, arm


def test_the_share_via_relay_is_a_fraction_of_the_samples_while_data_flows():
    run = run_one("drops reports", 0.05, "tick", 1)
    assert 0.0 <= run.via_relay <= 1.0
    assert run.samples == int((STREAM_END_S - ONSET_S) / ALARM_POLL_S)


def test_at_10_percent_loss_the_dropper_draws_more_of_the_data_than_loss_alone():
    """Seeds 0-9, tick: 0.020 honest against 0.071 with the dropper. The
    difference holds in both OGM-schedule draws of the module's sweep, where a
    single seed's share flips with which side of a flap it lands on."""
    share = {
        arm: statistics.fmean(run_one(arm, 0.1, "tick", s).via_relay for s in range(10))
        for arm in ("honest", "drops reports")
    }
    assert share["drops reports"] > 2 * share["honest"]
