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
    FieldDraw,
    FieldRanges,
    TrafficRanges,
    best_path_relays,
    draw_field,
    relay_load,
)
from wayfinder_sim.scenario import FIXED_MACS
from wayfinder_sim.security import Mesh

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


def _receptions(sim):
    """Every router's per-neighbour link samples: what the channel's dice
    decided it heard."""
    return {
        n: sorted(
            (r.iface_idx, r.ewma_quality, r.sample_count)
            for r in sim.driver(n).link_quality_records()
        )
        for n in sim.node_names
    }


def test_a_field_can_be_rerun_on_other_channel_dice():
    """A placebo for a paired comparison (wf-ef7w): the same field, radios,
    tick phases and streams, with only the channel's per-frame draws changed.
    Left unset, the dice are the draw's own seed."""
    d = draw_field(2)
    runs = {
        "default": d.build_simulation(),
        "own seed": d.build_simulation(delivery_seed=d.seed),
        "other": d.build_simulation(delivery_seed=f"{d.seed}/placebo"),
    }
    for sim in runs.values():
        sim.run(until_s=20.0)
    assert _receptions(runs["default"]) == _receptions(runs["own seed"])
    assert _receptions(runs["default"]) != _receptions(runs["other"])


def test_a_field_can_be_rerun_on_another_ogm_schedule():
    """A field runs on its own seed's schedule unless given another (wf-k9ff)."""
    d = draw_field(2)
    runs = {
        "fixed": d.build_simulation(mac_seed=FIXED_MACS),
        "drawn": d.build_simulation(),
        "again": d.build_simulation(mac_seed=d.seed),
        "other": d.build_simulation(mac_seed=d.seed + 1000),
    }
    for sim in runs.values():
        sim.run(until_s=20.0)
    heard = {k: _receptions(sim) for k, sim in runs.items()}
    assert heard["drawn"] == heard["again"]
    assert heard["drawn"] != heard["fixed"]
    assert heard["drawn"] != heard["other"]


# --- Data traffic across the insider (wf-ef7w) ------------------------------
#
# A drawn field carried no data stream, so a selective forwarder or a grayhole
# had nothing to withhold and its routers' state stayed bit for bit its honest
# twin's (`ml/src/wayfinder_ml/insider_twin.py`). `TrafficRanges` draws a few
# streams whose start-time best path crosses an insider.

CENTRAL = AttackRanges(placement="central")


def test_no_traffic_ranges_draw_no_streams():
    assert draw_field(4).streams == ()
    assert draw_field(4, attack=CENTRAL).streams == ()


def test_one_seed_draws_one_traffic():
    assert draw_field(9, attack=CENTRAL, traffic=TrafficRanges()) == draw_field(
        9, attack=CENTRAL, traffic=TrafficRanges()
    )


def test_traffic_leaves_the_field_and_its_attack_unchanged():
    """Drawn from its own stream of the seed, so adding traffic moves neither
    the radios nor the insiders, and an attacked field with traffic still
    pairs with the same field without it."""
    for seed in SEEDS:
        with_traffic = draw_field(seed, attack=CENTRAL, traffic=TrafficRanges())
        assert dataclasses.replace(with_traffic, streams=()) == draw_field(
            seed, attack=CENTRAL
        )


def test_drawn_streams_lie_in_their_ranges_between_honest_radios():
    traffic = TrafficRanges(streams=(2, 4), rate_hz=(1.0, 8.0), start_s=(5.0, 15.0))
    for seed in SEEDS:
        d = draw_field(seed, attack=CENTRAL, traffic=traffic)
        insiders = {i.node for i in d.insiders}
        assert len(d.streams) <= 4
        pairs = [(s.src, s.dst) for s in d.streams]
        assert len(set(pairs)) == len(pairs)
        for s in d.streams:
            assert s.src != s.dst
            assert {s.src, s.dst}.isdisjoint(insiders)
            assert 1.0 <= s.rate_hz <= 8.0
            assert 5.0 <= s.start_s <= 15.0
            assert s.duration_s == traffic.duration_s[0]


def _crossed(d: FieldDraw, src: str, dst: str) -> set[str]:
    """The insiders some best start-time path from `src` to `dst` relays
    through."""
    starts = [m.position(0.0) for m in d.mobilities]
    index = {n: i for i, n in enumerate(d.names)}
    relays = best_path_relays(starts, d.radio, index[src], index[dst])
    return {d.names[i] for i in relays} & {i.node for i in d.insiders}


def test_streams_cross_an_insider_on_their_start_time_best_path():
    """Each stream's `crosses` names the insiders some best start-time path
    of its pair relays through (`best_path_relays`), and is never empty
    while any honest pair's path crosses one."""
    crossing_fields = 0
    for seed in SEEDS:
        d = draw_field(seed, attack=CENTRAL, traffic=TrafficRanges())
        insiders = {i.node for i in d.insiders}
        honest = [n for n in d.names if n not in insiders]
        any_pair_crosses = any(
            _crossed(d, a, b) for a in honest for b in honest if a != b
        )
        for s in d.streams:
            assert set(s.crosses) == _crossed(d, s.src, s.dst)
            assert bool(s.crosses) == any_pair_crosses
        crossing_fields += any(s.crosses for s in d.streams)
    assert crossing_fields > len(SEEDS) // 2


def test_with_no_pair_to_cross_streams_are_drawn_among_all_radios():
    """A clean field, or one whose insiders relay nobody's best path, still
    carries traffic; its streams cross nothing."""
    d = draw_field(5, traffic=TrafficRanges(streams=(3, 3)))
    assert len(d.streams) == 3
    assert all(s.crosses == () for s in d.streams)


def test_best_path_relays_names_a_chain_middle_and_nothing_for_a_direct_link():
    radio = FreeSpacePathLoss(tx_power_dbm=0.0)
    step = _edge_of_range(radio) * 0.9
    points = [Vec3(0, 0, 2), Vec3(step, 0, 2), Vec3(2 * step, 0, 2)]
    assert best_path_relays(points, radio, 0, 2) == frozenset({1})
    assert best_path_relays(points, radio, 2, 0) == frozenset({1})
    assert best_path_relays(points, radio, 0, 1) == frozenset()


@pytest.mark.parametrize(
    "field,value",
    [
        ("streams", (2, 1)),
        ("streams", (0, 2)),
        ("rate_hz", (0.0, 1.0)),
        ("start_s", (-1.0, 0.0)),
        ("duration_s", (0.0, 0.0)),
    ],
)
def test_an_impossible_traffic_range_is_refused(field, value):
    with pytest.raises(ValueError, match=field):
        dataclasses.replace(TrafficRanges(), **{field: value})


def _crossing_selective_forwarder() -> FieldDraw:
    """A static field whose central insider is a selective forwarder that a
    drawn stream crosses."""
    ranges = dataclasses.replace(FieldRanges(), mobile_fraction=(0.0, 0.0))
    attack = AttackRanges(behaviours=("selective_forwarding",), placement="central")
    for seed in range(100):
        d = draw_field(seed, ranges, attack=attack, traffic=TrafficRanges())
        if any(s.crosses for s in d.streams):
            return d
    raise AssertionError("no seed in 0-99 has a stream across its insider")


def test_a_drawn_stream_gives_a_selective_forwarder_data_to_withhold():
    """The point of the draw: without traffic the insider drops nothing, with
    it the insider drops the stream's frames, and the flow sees the loss."""
    d = _crossing_selective_forwarder()
    (bad,) = d.insiders
    quiet = dataclasses.replace(d, streams=()).build_simulation()
    quiet.run(until_s=30.0, sample_interval_ms=1000)
    assert quiet.insider_drops(bad.node) == 0

    busy = d.build_simulation()
    busy.run(until_s=30.0, sample_interval_ms=1000)
    assert busy.insider_drops(bad.node) > 0
    assert len(busy.flows) == len(d.streams)
    for flow, s in zip(busy.flows, d.streams):
        assert (flow.src, flow.dest) == (s.src, s.dst)
        assert flow.sent


def test_a_field_can_be_built_as_a_signed_mesh():
    mesh = Mesh(root_seed=bytes(32))
    sim = draw_field(2).build_simulation(mesh=mesh)
    assert all(sim.keypair(n) is not None for n in sim.node_names)
    assert draw_field(2).build_simulation().keypair("n0") is None


@pytest.mark.parametrize("timing", ["tick", "arrival"])
def test_a_field_is_built_with_the_timing_asked_for(timing):
    assert draw_field(0).build_simulation(timing=timing).timing == timing
