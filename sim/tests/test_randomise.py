"""`wayfinder_sim.randomise`: a whole field (node count, placement, mobility,
channel) drawn from one seed. Roadmap 1.4, and `ml/README.md`'s first gap: a
dataset swept over one fixed topology teaches that topology only."""

from __future__ import annotations

import dataclasses

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.insider import Insider
from wayfinder_sim.mobility import Static, Vec3, Waypoints
from wayfinder_sim.randomise import (
    CONNECTED_DELIVERY,
    AttackRanges,
    FieldRanges,
    draw_field,
    relay_load,
)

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


# --- Where the attacker sits: uniform capture vs the busiest relay ----------


def _delivery(a: Vec3, b: Vec3, radio: FreeSpacePathLoss) -> float:
    rssi = radio.tx_power_dbm + radio.rx_gain_dbi - radio.path_loss_db(a.distance_to(b))
    return radio.delivery_probability(rssi)


def _edge_of_range(radio: FreeSpacePathLoss) -> float:
    """The longest whole-metre distance a link still counts as connected."""
    d = 1.0
    while _delivery(Vec3(0, 0, 2), Vec3(d + 1.0, 0, 2), radio) >= CONNECTED_DELIVERY:
        d += 1.0
    return d


def test_relay_load_puts_a_chain_on_its_middle_radio():
    radio = FreeSpacePathLoss(tx_power_dbm=0.0)
    step = _edge_of_range(radio) * 0.9
    points = [Vec3(0, 0, 2), Vec3(step, 0, 2), Vec3(2 * step, 0, 2)]
    assert _delivery(points[0], points[2], radio) < CONNECTED_DELIVERY
    # The ends cannot hear each other, so every path between them crosses n1.
    load = relay_load(points, radio)
    assert load[1] > 0.0
    assert load[0] == load[2] == 0.0


def test_relay_load_prefers_two_strong_hops_over_one_marginal_link():
    """BATMAN multiplies link qualities and docks a little per hop, so two
    near-perfect hops beat one link at the waterfall's midpoint, and the
    radio between them carries that traffic."""
    radio = FreeSpacePathLoss(tx_power_dbm=10.0)
    far = _edge_of_range(radio)
    points = [Vec3(0, 0, 2), Vec3(far / 2, 0, 2), Vec3(far, 0, 2)]
    assert _delivery(points[0], points[2], radio) >= CONNECTED_DELIVERY
    assert relay_load(points, radio)[1] > 0.0


def test_relay_load_towards_one_radio_counts_only_the_flows_to_it():
    """A four-radio chain where only neighbours hear each other. Towards n0,
    n1 carries the flows from n2 and n3, n2 the one from n3, and nothing
    is charged to the flows' ends."""
    radio = FreeSpacePathLoss(tx_power_dbm=0.0)
    step = _edge_of_range(radio) * 0.9
    points = [Vec3(i * step, 0, 2) for i in range(4)]
    assert relay_load(points, radio, towards=0) == pytest.approx([0.0, 2.0, 1.0, 0.0])
    # Over every ordered pair instead, the two middle radios tie.
    assert relay_load(points, radio) == pytest.approx([0.0, 4.0, 4.0, 0.0])


def test_uniform_is_the_default_placement():
    assert AttackRanges().placement == "uniform"


def test_an_unknown_placement_is_refused():
    with pytest.raises(ValueError, match="placement"):
        AttackRanges(placement="edge")


def test_central_placement_captures_the_busiest_relays():
    for seed in SEEDS:
        d = draw_field(seed, attack=AttackRanges(insiders=(1, 2), placement="central"))
        load = relay_load([m.position(0.0) for m in d.mobilities], d.radio)
        captured = {d.names.index(i.node) for i in d.insiders}
        spared = set(range(d.node_count)) - captured
        assert min(load[i] for i in captured) >= max(load[i] for i in spared)


def test_central_placement_moves_the_insiders_and_nothing_else():
    """Paired comparison: for one seed, a central attack draws the same
    count, behaviours and parameters as the uniform one, on other radios."""
    for seed in SEEDS:
        uniform = draw_field(seed, attack=AttackRanges(insiders=(1, 3)))
        central = draw_field(
            seed, attack=AttackRanges(insiders=(1, 3), placement="central")
        )
        assert dataclasses.replace(central, insiders=()) == draw_field(seed)

        def strip(d):
            return [(i.behaviour, i.insider, i.at_s) for i in d.insiders]

        assert strip(central) == strip(uniform)


def test_central_insiders_carry_more_relay_load_than_uniform_ones():
    """The point of the option: a captured radio drawn uniformly is often a
    leaf that carries nothing; a central one is not."""

    def mean_load(placement):
        total = 0.0
        for seed in SEEDS:
            d = draw_field(seed, attack=AttackRanges(placement=placement))
            load = relay_load([m.position(0.0) for m in d.mobilities], d.radio)
            total += load[d.names.index(d.insiders[0].node)]
        return total / len(SEEDS)

    assert mean_load("central") > mean_load("uniform")


def test_a_link_delivers_well_up_close_and_not_at_all_far_away():
    d = draw_field(0)
    a, b = d.names[0], d.names[1]
    assert d.delivery_at(a, a, 0.0) == pytest.approx(1.0)
    p = d.delivery_at(a, b, 0.0)
    assert 0.0 <= p <= 1.0
    assert d.delivery_at(a, b, 0.0) == d.delivery_at(b, a, 0.0)


def test_every_radio_reaches_every_other_at_the_start():
    d = draw_field(3)
    assert all(d.reaches(d.names[0], other, 0.0) for other in d.names[1:])


def test_removing_a_chain_middle_cuts_its_ends_apart():
    radio = FreeSpacePathLoss(tx_power_dbm=0.0)
    step = _edge_of_range(radio) * 0.9
    d = dataclasses.replace(
        draw_field(0, FieldRanges(nodes=(3, 3))),
        radio=radio,
        mobilities=tuple(Static(Vec3(i * step, 0.0, 2.0)) for i in range(3)),
    )
    a, mid, b = d.names
    assert d.delivery_at(a, mid, 0.0) >= CONNECTED_DELIVERY
    assert d.delivery_at(a, b, 0.0) < CONNECTED_DELIVERY
    assert d.reaches(a, b, 0.0)
    assert not d.reaches(a, b, 0.0, without={mid})


def test_a_field_can_be_built_with_keepalives_on_every_radio():
    d = draw_field(2)
    quiet, chatty = d.build_simulation(), d.build_simulation(keepalive_ms=250)
    quiet.run(until_s=10.0)
    chatty.run(until_s=10.0)
    sent = lambda sim: sum(sim.tx_frames(n) for n in sim.node_names)
    assert sent(chatty) > sent(quiet)
