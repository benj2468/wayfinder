"""Pins `sim/scenarios/report_path_fields.py`: report-path droppers on the
random fields, where flows share hops and cross each other (design 46 §7.4)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from report_path_fields import CLASSES, classify, paired, run_one, split, table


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


def test_the_dropper_has_an_honest_first_hop_blamed_that_the_honest_arm_does_not():
    # Seed 19, tick, one captured: two reports-only flows are blamed only
    # with the dropper. If the alarm or its subject stopped matching,
    # `blamed_after_s` would be `None` in both arms and this would fail.
    runs = [run_one(1, arm, "tick", 19) for arm in ("honest", "drops reports")]
    honest, dropper = runs
    newly = [
        (h, d)
        for h, d in zip(honest.flows, dropper.flows, strict=True)
        if d.cls == h.cls == "reports only"
        and d.blamed_after_s is not None
        and h.blamed_after_s is None
    ]
    assert len(newly) == 2
    for _, d in newly:
        assert d.first_hop not in dropper.captured
        assert 0.0 <= d.held <= 1.0
    assert paired(runs) == (
        "tick, 1 captured: of 3 reports-only flows, "
        "2 blamed only with the dropper, 0 only without"
    )
    assert "| tick | 1 | newly | 2 |" in split(runs)


def test_the_table_has_a_row_per_cell_and_class():
    runs = [run_one(1, arm, "tick", 0) for arm in ("honest", "drops reports")]
    text = table(runs)
    assert "| tick | 1 | honest | reports only |" in text
    assert "| tick | 1 | drops reports | reports only |" in text
