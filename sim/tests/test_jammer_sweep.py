"""Pins what `sim/scenarios/jammer_sweep.py` claims: roadmap 1.5's worst-case
jammer placement sweep, over fields drawn from a seed rather than one grid.

The full sweep (twenty fields, two powers, a grid of positions each) is the
script's job. These tests pin what its published numbers rest on: where each
placement stands, that a jammer changes nothing before it switches on, how a
field's worst case and stand-off reach are read off its runs, and, on one
small field, the ordering the summary reports.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from jammer_sweep import (
    GATEWAY,
    GRID_N,
    KINDS,
    RANGES,
    STANDOFFS_M,
    FieldResult,
    JamRun,
    Placement,
    placements,
    print_summary,
    run_field,
    run_placement,
    showcase,
)
from wayfinder_sim.randomise import draw_field, relay_load
from wayfinder_sim.showcase import showcase_dict

SMALL_SEED = 2
"""Seven static radios over 864 m: the cheapest field in the sweep's range,
about 0.1 s a run."""


def _pos(draw, name):
    return draw.mobilities[draw.names.index(name)].position(0.0)


def test_the_sweep_draws_static_fields():
    # A placement is a position relative to the radios; on a moving field
    # the same spot means something else by the time the jammer is on.
    assert RANGES.mobile_fraction == (0.0, 0.0)
    assert all(draw_field(s, RANGES).mobile_count == 0 for s in range(4))


def test_placements_stand_where_their_kind_says():
    draw = draw_field(SMALL_SEED, RANGES)
    ps = placements(draw)
    assert {p.kind for p in ps} == set(KINDS)
    gw = _pos(draw, GATEWAY)

    (beside_gw,) = [p for p in ps if p.kind == "gateway"]
    assert math.hypot(beside_gw.x - gw.x, beside_gw.y - gw.y) < 10.0

    points = [m.position(0.0) for m in draw.mobilities]
    load = relay_load(points, draw.radio)
    busiest = max(
        (n for n in draw.names if n != GATEWAY),
        key=lambda n: (load[draw.names.index(n)], -draw.names.index(n)),
    )
    (beside_relay,) = [p for p in ps if p.kind == "busiest_relay"]
    assert beside_relay.target == busiest
    b = _pos(draw, busiest)
    assert math.hypot(beside_relay.x - b.x, beside_relay.y - b.y) < 10.0

    standoff = [p for p in ps if p.kind == "standoff"]
    assert [p.standoff_m for p in standoff] == list(STANDOFFS_M)
    for p in standoff:
        assert math.hypot(p.x - gw.x, p.y - gw.y) == pytest.approx(p.standoff_m)

    grid = [p for p in ps if p.kind == "grid"]
    assert len(grid) == GRID_N * GRID_N
    xs = sorted({p.x for p in grid})
    # The grid covers the field's square, plus a margin outside it.
    assert xs[0] < 0.0 and xs[-1] > draw.side_m


def test_a_jammer_changes_nothing_before_it_switches_on():
    draw = draw_field(SMALL_SEED, RANGES)
    quiet = run_placement(draw, None, 20.0)
    gw = next(p for p in placements(draw) if p.kind == "gateway")
    jammed = run_placement(draw, gw, 20.0)
    assert quiet.before == jammed.before > 0.0
    assert quiet.kept == pytest.approx(quiet.during / quiet.before)


def _run(kind, kept, standoff_m=None):
    p = Placement(kind, 0.0, 0.0, standoff_m=standoff_m)
    return JamRun(seed=0, power_dbm=5.0, placement=p, before=1.0, during=kept)


def test_a_fields_worst_case_and_reach_are_read_off_its_runs():
    result = FieldResult(
        seed=0,
        power_dbm=5.0,
        runs=(
            _run("gateway", 0.02),
            _run("busiest_relay", 0.7),
            _run("standoff", 0.1, 100.0),
            _run("standoff", 0.4, 200.0),
            _run("standoff", 0.9, 400.0),
            _run("standoff", 0.3, 800.0),  # behind another radio: still counts
            _run("grid", 0.01),
            _run("grid", 0.95),
        ),
    )
    assert result.worst == pytest.approx(0.01)
    assert result.kept_at("gateway") == pytest.approx(0.02)
    assert result.kept_at("busiest_relay") == pytest.approx(0.7)
    # Within the tie margin of the worst position found anywhere.
    assert result.gateway_is_worst
    # The farthest stand-off that still denied half the traffic.
    assert result.reach_m() == 800.0


def test_a_field_where_no_standoff_halves_traffic_has_no_reach():
    result = FieldResult(
        seed=0,
        power_dbm=5.0,
        runs=(
            _run("gateway", 0.2),
            _run("standoff", 0.8, 100.0),
            _run("grid", 0.1),
        ),
    )
    assert result.reach_m() == 0.0
    assert not result.gateway_is_worst


@pytest.fixture(scope="module")
def small_field():
    return [run_field(draw_field(SMALL_SEED, RANGES), p) for p in (5.0, 20.0)]


def test_beside_the_gateway_denies_more_than_beside_the_busiest_relay(small_field):
    weak, strong = small_field
    for r in small_field:
        assert r.kept_at("gateway") <= r.kept_at("busiest_relay")
        assert r.kept_at("gateway") < 0.1
    # A louder jammer reaches at least as far from the gateway.
    assert strong.reach_m() >= weak.reach_m()


def test_summary_and_export(small_field, capsys):
    print_summary(small_field)
    out = capsys.readouterr().out
    assert "5 dBm" in out and "20 dBm" in out
    data = showcase_dict(showcase(small_field, seeds=1))
    assert data["slug"] == "jammer-sweep"
    _header, *rows = data["table"]
    assert len(rows) == 2
