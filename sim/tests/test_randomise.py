"""`wayfinder_sim.randomise`: a whole field (node count, placement, mobility,
channel) drawn from one seed. Roadmap 1.4, and `ml/README.md`'s first gap: a
dataset swept over one fixed topology teaches that topology only."""

from __future__ import annotations

import dataclasses

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.insider import Insider
from wayfinder_sim.mobility import Static, Waypoints
from wayfinder_sim.randomise import AttackRanges, FieldRanges, draw_field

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


# Attacker placement (roadmap 1.4's last parameter family): which radios are
# captured, how each misbehaves, and from when.


def test_no_attack_ranges_draw_no_insiders():
    assert draw_field(4).insiders == ()


def test_one_seed_draws_one_attack():
    assert draw_field(7, attack=AttackRanges()) == draw_field(7, attack=AttackRanges())


def test_an_attack_leaves_the_field_it_lands_on_unchanged():
    """Paired comparison: the attacked episode and the clean one share every
    radio, route and channel draw, so a difference between them is the
    attack's and not the geometry's."""
    for seed in SEEDS:
        attacked = draw_field(seed, attack=AttackRanges(insiders=(1, 3)))
        assert dataclasses.replace(attacked, insiders=()) == draw_field(seed)


def test_drawn_insiders_lie_in_their_ranges_and_on_distinct_radios():
    attack = AttackRanges(insiders=(1, 3), onset_s=(5.0, 20.0))
    kinds = set()
    for seed in SEEDS:
        d = draw_field(seed, attack=attack)
        names = [i.node for i in d.insiders]
        assert 1 <= len(names) <= 3
        assert len(set(names)) == len(names)
        assert set(names) <= set(d.names)
        assert d.node_count - len(names) >= 2, "two honest radios remain"
        for i in d.insiders:
            kinds.add(i.behaviour)
            assert i.behaviour in attack.behaviours
            assert 5.0 <= i.at_s <= 20.0
            if i.behaviour == "grayhole":
                lo, hi = attack.drop_fraction
                assert lo <= i.insider.drop_fraction <= hi
            if i.behaviour == "delaying":
                lo, hi = attack.delay_ms
                assert lo <= i.insider.delay_ms <= hi
    assert kinds == set(attack.behaviours), "every behaviour turns up over 20 seeds"


def test_the_seed_varies_where_the_attacker_sits():
    placed = {draw_field(s, attack=AttackRanges()).insiders[0].node for s in SEEDS}
    assert len(placed) > 3


@pytest.mark.parametrize(
    "behaviour, expected",
    [
        ("selective_forwarding", Insider.selective_forwarding()),
        ("blackhole", Insider.blackhole()),
    ],
)
def test_a_pinned_behaviour_draws_that_insider(behaviour, expected):
    d = draw_field(2, attack=AttackRanges(behaviours=(behaviour,)))
    assert [i.insider for i in d.insiders] == [expected]


@pytest.mark.parametrize(
    "field, value",
    [
        ("insiders", (-1, 2)),
        ("insiders", (3, 1)),
        ("behaviours", ()),
        ("behaviours", ("wormhole",)),
        ("drop_fraction", (0.0, 0.5)),
        ("drop_fraction", (0.5, 1.5)),
        ("delay_ms", (0.0, 100.0)),
        ("onset_s", (-1.0, 0.0)),
    ],
)
def test_an_impossible_attack_range_is_refused(field, value):
    with pytest.raises(ValueError, match=field):
        dataclasses.replace(AttackRanges(), **{field: value})


def test_more_insiders_than_the_field_can_hold_is_refused():
    """An episode needs two honest radios to carry traffic between."""
    ranges = dataclasses.replace(FieldRanges(), nodes=(4, 4))
    with pytest.raises(ValueError, match="insiders"):
        draw_field(0, ranges, attack=AttackRanges(insiders=(3, 3)))


def test_a_drawn_attack_is_applied_to_the_simulation():
    """A blackhole sends nothing, so once it is on its drop counter moves and
    a clean radio's does not."""
    ranges = dataclasses.replace(FieldRanges(), mobile_fraction=(0.0, 0.0))
    d = draw_field(3, ranges, attack=AttackRanges(behaviours=("blackhole",)))
    (bad,) = d.insiders
    sim = d.build_simulation()
    sim.run(until_s=10.0, sample_interval_ms=1000)
    assert sim.insider_drops(bad.node) > 0
    honest = next(n for n in d.names if n != bad.node)
    assert sim.insider_drops(honest) == 0
