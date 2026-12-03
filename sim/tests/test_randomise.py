"""`wayfinder_sim.randomise`: a whole field (node count, placement, mobility,
channel) drawn from one seed. Roadmap 1.4, and `ml/README.md`'s first gap: a
dataset swept over one fixed topology teaches that topology only."""

from __future__ import annotations

import dataclasses

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.mobility import Static, Waypoints
from wayfinder_sim.randomise import FieldRanges, draw_field

SEEDS = range(20)


def test_one_seed_draws_one_field():
    assert draw_field(7) == draw_field(7)


def test_the_seed_varies_the_topology_not_only_the_channel_draws():
    draws = [draw_field(s) for s in SEEDS]
    assert len({d.node_count for d in draws}) > 3
    assert len({d.radio for d in draws}) == len(draws)
    assert len({d.mobilities for d in draws}) == len(draws)
    assert any(d.mobile_count > 0 for d in draws)


def test_every_drawn_parameter_lies_in_its_range():
    ranges = FieldRanges()
    for seed in SEEDS:
        d = draw_field(seed, ranges)
        lo, hi = ranges.nodes
        assert lo <= d.node_count <= hi
        assert ranges.side_m[0] <= d.side_m <= ranges.side_m[1]
        assert ranges.tx_power_dbm[0] <= d.radio.tx_power_dbm <= ranges.tx_power_dbm[1]
        assert (
            ranges.noise_sigma_db[0]
            <= d.radio.noise_sigma_db
            <= ranges.noise_sigma_db[1]
        )
        for m in d.mobilities:
            points = (m.at,) if isinstance(m, Static) else m.points
            for p in points:
                assert 0.0 <= p.x <= d.side_m and 0.0 <= p.y <= d.side_m
            if isinstance(m, Waypoints):
                assert ranges.speed_m_s[0] <= m.speed_m_s <= ranges.speed_m_s[1]


def test_the_starting_field_is_connected():
    """A field split in two produces rows whose true next hop does not exist,
    so the draw places nodes again until every node reaches every other over
    links whose delivery probability is at least one half."""
    for seed in SEEDS:
        d = draw_field(seed)
        assert d.connected_at(0.0), f"seed {seed} drew a disconnected field"


def test_a_pinned_range_pins_that_parameter():
    ranges = dataclasses.replace(
        FieldRanges(), nodes=(9, 9), mobile_fraction=(0.0, 0.0)
    )
    for seed in range(5):
        d = draw_field(seed, ranges)
        assert d.node_count == 9
        assert d.mobile_count == 0
        assert all(isinstance(m, Static) for m in d.mobilities)


@pytest.mark.parametrize(
    "field, value",
    [
        ("nodes", (1, 5)),
        ("nodes", (8, 4)),
        ("side_m", (500.0, 100.0)),
        ("mobile_fraction", (0.0, 1.5)),
        ("speed_m_s", (0.0, 5.0)),
    ],
)
def test_an_impossible_range_is_refused(field, value):
    with pytest.raises(ValueError, match=field):
        dataclasses.replace(FieldRanges(), **{field: value})


def test_a_field_that_cannot_be_connected_is_refused_not_looped_on():
    """Two nodes 50 km apart on a 14 dBm radio never connect; the draw must
    say so rather than resample forever."""
    ranges = dataclasses.replace(
        FieldRanges(),
        nodes=(2, 2),
        side_m=(50_000.0, 50_000.0),
        tx_power_dbm=(0.0, 0.0),
    )
    with pytest.raises(ValueError, match="connected"):
        draw_field(0, ranges)


def test_a_drawn_field_builds_a_simulation_that_routes():
    d = draw_field(3, dataclasses.replace(FieldRanges(), mobile_fraction=(0.0, 0.0)))
    sim = d.build_simulation()
    assert list(sim.node_names) == list(d.names)
    sim.run(until_s=15.0, sample_interval_ms=1000)
    a = d.names[0]
    assert all(sim.has_route(a, b) for b in d.names[1:]), (
        "a connected static start converges"
    )
