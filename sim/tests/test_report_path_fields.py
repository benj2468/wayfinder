"""Pins `sim/scenarios/report_path_fields.py`: report-path droppers on the
random fields, where flows share hops and cross each other (design 46 §7.4)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from report_path_fields import CLASSES, classify, run_one, table


def test_a_flow_is_classed_by_where_the_captured_radios_sit_on_its_two_ways():
    captured = frozenset({"c"})
    assert classify(("s", "a", "d"), ("d", "c", "s"), captured) == "reports only"
    assert classify(("s", "c", "d"), ("d", "c", "s"), captured) == "data"
    assert classify(("s", "c", "d"), ("d", "a", "s"), captured) == "data"
    assert classify(("s", "a", "d"), ("d", "a", "s"), captured) == "neither"
    # A way that breaks is neither: nothing says where the reports went.
    assert classify(("s", "a", "d"), None, captured) == "broken"
    assert set(CLASSES) == {"reports only", "data", "neither", "broken"}


def test_each_flow_of_a_field_is_measured_once_and_the_arms_share_the_flows():
    honest = run_one(1, "honest", "tick", 0)
    dropper = run_one(1, "drops reports", "tick", 0)
    assert len(honest.flows) == len(dropper.flows) == 8
    assert [f.flow for f in honest.flows] == [f.flow for f in dropper.flows]
    for f in honest.flows + dropper.flows:
        assert f.cls in CLASSES
        assert 0.0 <= f.via_captured <= 1.0
        assert 0.0 <= f.back_via_captured <= 1.0
        assert 0.0 <= f.after <= 1.0


def test_a_blamed_hop_is_the_first_hop_at_the_onset_and_honest_unless_the_data_crosses():
    run = run_one(1, "drops reports", "tick", 0)
    for f in run.flows:
        if f.cls in ("reports only", "neither"):
            assert f.first_hop not in run.captured


def test_the_table_has_a_row_per_cell_and_class():
    runs = [run_one(1, arm, "tick", 0) for arm in ("honest", "drops reports")]
    text = table(runs)
    assert "| tick | 1 | honest | reports only |" in text
    assert "| tick | 1 | drops reports | reports only |" in text
