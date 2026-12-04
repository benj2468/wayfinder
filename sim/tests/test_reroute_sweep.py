"""Pins what `sim/scenarios/reroute_sweep.py` claims: roadmap 1.5's
time-to-reroute sweep, over fields drawn from a seed rather than one grid.

The expensive part (a sweep over twenty fields) is the script's job. These
tests pin the parts a published number rests on: which flow is measured,
how every failure is classified, that nothing is dropped from the summary
silently, and that keep-alives heal faster on random fields too.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from reroute_sweep import (
    FAIL_AT_S,
    MEASURED,
    OUTCOMES,
    RANGES,
    Failure,
    classify,
    pair,
    pick_flow,
    run_failure,
    showcase,
    summarise,
)
from wayfinder_sim.randomise import CONNECTED_DELIVERY, draw_field
from wayfinder_sim.showcase import showcase_dict

PICK_SEEDS = range(6)


def test_the_measured_flow_cannot_go_direct_and_survives_its_relay():
    picks = [
        (draw_field(s, RANGES), pick_flow(draw_field(s, RANGES))) for s in PICK_SEEDS
    ]
    found = [(d, p) for d, p in picks if p is not None]
    assert len(found) >= 4, "the sweep's fields should offer a multi-hop flow"
    for d, p in found:
        assert d.delivery_at(p.src, p.dst, FAIL_AT_S) < CONNECTED_DELIVERY
        assert len(p.path) >= 3
        assert p.path[0] == p.src and p.path[-1] == p.dst
        assert d.reaches(p.src, p.dst, FAIL_AT_S, without={p.path[1]})


def test_one_field_picks_one_flow():
    assert pick_flow(draw_field(1, RANGES)) == pick_flow(draw_field(1, RANGES))


@pytest.mark.parametrize(
    "path, alternative, before, restored, expected",
    [
        (None, True, 0.0, None, "no_route"),
        (("a", "b"), True, 1.0, None, "direct"),
        (("a", "r", "b"), False, 1.0, 3.0, "no_alternative"),
        (("a", "r", "b"), True, 0.5, 3.0, "unhealthy"),
        (("a", "r", "b"), True, 1.0, 3.0, "rerouted"),
        (("a", "r", "b"), True, 1.0, None, "not_restored"),
    ],
)
def test_every_failure_lands_in_exactly_one_outcome(
    path, alternative, before, restored, expected
):
    assert classify(path, alternative, before, restored) == expected
    assert expected in OUTCOMES


def test_a_failure_kills_the_relay_its_own_flow_crossed():
    d = draw_field(3, RANGES)
    f = run_failure(d, pick_flow(d), keepalive_ms=None)
    assert f.outcome in MEASURED
    assert f.path_before is not None
    assert f.victim == f.path_before[1]
    assert f.victim not in (f.src, f.dst)
    assert f.overhead_fps > 0.0


def test_a_failure_is_deterministic_for_its_seed():
    d = draw_field(3, RANGES)
    p = pick_flow(d)
    assert run_failure(d, p, keepalive_ms=None) == run_failure(d, p, keepalive_ms=None)


def _synthetic(seed: int, ka: int | None, outcome: str, restored: float | None):
    return Failure(
        seed=seed,
        keepalive_ms=ka,
        src="a",
        dst="b",
        path_before=("a", "r", "b"),
        victim="r",
        outcome=outcome,
        delivered_before=1.0,
        restored_s=restored,
        delivered_after=0.9,
        overhead_fps=2.0 if ka is None else 6.0,
    )


def test_the_summary_counts_every_outcome_and_censors_the_unrestored():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(1, None, "rerouted", 10.0),
        _synthetic(2, None, "not_restored", None),
        _synthetic(3, None, "direct", None),
        _synthetic(0, 250, "rerouted", 1.0),
    ]
    by_setting = {s.keepalive_ms: s for s in summarise(failures)}
    plain = by_setting[None]
    assert plain.counts["rerouted"] == 2
    assert plain.counts["not_restored"] == 1
    assert plain.counts["direct"] == 1
    assert sum(plain.counts.values()) == 4
    assert plain.measured == 3
    # A failure that never steadied took longer than the window: it sits at
    # the top of the order, not outside it.
    assert plain.median_s == 10.0
    assert plain.worst_s == math.inf
    assert by_setting[250].median_s == 1.0
    assert by_setting[250].worst_s == 1.0


def test_a_median_most_of_whose_failures_never_healed_is_unbounded():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(1, None, "not_restored", None),
        _synthetic(2, None, "not_restored", None),
    ]
    (plain,) = summarise(failures)
    assert plain.median_s == math.inf


def test_settings_are_compared_only_on_fields_measured_under_every_one():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(0, 250, "rerouted", 1.0),
        _synthetic(1, None, "rerouted", 30.0),
        _synthetic(1, 250, "unhealthy", None),
        _synthetic(2, None, "not_restored", None),
        _synthetic(2, 250, "rerouted", 2.0),
    ]
    paired = {s.keepalive_ms: s for s in pair(summarise(failures))}
    assert {f.seed for f in paired[None].failures} == {0, 2}
    assert {f.seed for f in paired[250].failures} == {0, 2}
    assert paired[None].worst_s == math.inf
    assert paired[250].worst_s == 2.0


def test_the_showcase_states_what_was_excluded():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(1, None, "unhealthy", None),
        _synthetic(0, 250, "rerouted", 1.0),
        _synthetic(1, 250, "not_restored", None),
    ]
    data = showcase_dict(showcase(failures, seeds=2))
    assert data["slug"] == "reroute-sweep"
    header, *rows = data["table"]
    assert "not restored" in header
    assert len(rows) == 2
    json.dumps(data, allow_nan=False)


def test_keepalives_heal_faster_on_the_same_fields():
    failures = []
    for seed in range(12):
        draw = draw_field(seed, RANGES)
        pick = pick_flow(draw)
        if pick is not None:
            failures += [run_failure(draw, pick, keepalive_ms=ka) for ka in (None, 250)]
    paired = {s.keepalive_ms: s for s in pair(summarise(failures))}
    assert len(paired[None].failures) >= 3
    assert paired[250].median_s < paired[None].median_s
