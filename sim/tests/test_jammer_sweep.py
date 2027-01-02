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
    reach_counts,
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


def test_the_sweep_runs_under_arrival_timing():
    """Design 50 §4: every placement's run puts a frame on the air when the
    radio would, at the shared segment's 10 ms default delay."""
    from jammer_sweep import build_simulation

    sim = build_simulation(draw_field(SMALL_SEED, RANGES), mac_seed=0)
    assert sim.timing == "arrival"
    assert {link.tx_delay_s for link in sim._links} == {0.010}


def test_placements_stand_where_their_kind_says():
    draw = draw_field(SMALL_SEED, RANGES)
    ps = placements(draw)
    assert {p.kind for p in ps} == set(KINDS)
    gw = _pos(draw, GATEWAY)

    (beside_gw,) = [p for p in ps if p.kind == "gateway"]
    assert math.hypot(beside_gw.x - gw.x, beside_gw.y - gw.y) < 10.0

    # The relay is the one the most best paths *to the gateway* cross: every
    # flow in the sweep ends there. On this field that is not the radio
    # with the most load over every pair, so the two definitions are told
    # apart here.
    points = [m.position(0.0) for m in draw.mobilities]
    gw_i = draw.names.index(GATEWAY)
    to_gw = relay_load(points, draw.radio, towards=gw_i)
    every_pair = relay_load(points, draw.radio)

    def busiest(load):
        return max(
            (n for n in draw.names if n != GATEWAY),
            key=lambda n: (load[draw.names.index(n)], -draw.names.index(n)),
        )

    assert busiest(to_gw) != busiest(every_pair)
    (beside_relay,) = [p for p in ps if p.kind == "busiest_relay"]
    assert beside_relay.target == busiest(to_gw)
    # The share of the gateway's flows that crossed it, beside `kept` in the
    # report, is what tells a reroute from a relay that carried little.
    flows = len(draw.names) - 1
    assert beside_relay.share == pytest.approx(
        to_gw[draw.names.index(busiest(to_gw))] / flows
    )
    assert 0.0 < beside_relay.share <= 1.0
    b = _pos(draw, busiest(to_gw))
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


def _run(kind, kept, standoff_m=None, share=None):
    p = Placement(kind, 0.0, 0.0, standoff_m=standoff_m, share=share)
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


def test_reach_counts_count_the_runs_at_each_distance():
    """ "Halved from d m" is the run at d, not every field whose farthest
    halving stand-off is d or beyond: a field halved from 200 m and not from
    100 m is not counted at 100 m."""
    result = FieldResult(
        seed=0,
        power_dbm=5.0,
        runs=(
            _run("gateway", 0.02),
            _run("standoff", 0.8, 100.0),
            _run("standoff", 0.4, 200.0),
            _run("standoff", 0.9, 400.0),
            _run("standoff", 0.6, 800.0),
        ),
    )
    assert result.reach_m() == 200.0
    assert reach_counts([result]) == {100.0: 0, 200.0: 1, 400.0: 0, 800.0: 0}


@pytest.mark.parametrize(
    ("kept", "share", "rerouted"),
    [
        # Half the flows crossed the relay, and far more than half survived.
        (0.8, 0.5, True),
        # About what was left once the relay's own flows were lost: the
        # relay carried few, not the mesh routing round it.
        (0.85, 0.2, False),
        (0.55, 0.5, False),
    ],
)
def test_a_reroute_is_claimed_only_above_the_flows_that_missed_the_relay(
    kept, share, rerouted
):
    result = FieldResult(
        seed=0,
        power_dbm=5.0,
        runs=(_run("gateway", 0.0), _run("busiest_relay", kept, share=share)),
    )
    assert result.relay_share == share
    assert result.relay_rerouted is rerouted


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
