"""Pins what `sim/scenarios/mobility_sweep.py` claims: on a field whose radios
move, how often the route a router holds would actually carry a packet, how
often it is stale, and how often there is none, against how fast the radios
move and how fast the field advertises.

The sweep over forty fields is the script's job. These tests pin what a
published number rests on: how one pair's route is judged against the
geometry (`classify_pair`), that pairs the geometry has cut apart are counted
apart rather than charged to the router, that the speed sweep moves only the
speed (`draw_at_speed`, `static_twin`), and that a field nothing moves on
holds working routes once converged.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from mobility_sweep import (
    FIELDS,
    GONE_DELIVERY,
    MOVEMENT_FAULTS,
    PAIR_STATES,
    SPEEDS_M_S,
    Mobile,
    classify_pair,
    draw_at_speed,
    run_field,
    run_sweep,
    showcase,
    static_twin,
    summarise,
    tally,
)
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.mobility import Static, Vec3, Waypoints
from wayfinder_sim.randomise import FieldDraw
from wayfinder_sim.scenario import FIXED_MACS
from wayfinder_sim.showcase import showcase_dict


def _delivery_by(edges: set[frozenset[str]], weak: set[frozenset[str]] = frozenset()):
    """A delivery function: 1.0 over `edges`, just under half over `weak`
    (a grey-zone link), and nothing over any other pair."""

    def delivery(a: str, b: str) -> float:
        pair = frozenset((a, b))
        if pair in edges:
            return 1.0
        if pair in weak:
            return 0.4
        return 0.0

    return delivery


def _edges(*pairs: str) -> set[frozenset[str]]:
    return {frozenset(p) for p in pairs}


# A line a - b - c: a reaches c only through b.
LINE = _edges("ab", "bc")


def test_a_route_walked_over_live_links_to_its_destination_works():
    hops = {"a": {"c": "b"}, "b": {"c": "c"}}
    assert classify_pair(hops, _delivery_by(LINE), "a", "c") == "working"


def test_a_source_with_no_next_hop_has_no_route():
    assert classify_pair({"a": {}}, _delivery_by(LINE), "a", "c") == "no_route"


def test_a_route_over_a_link_that_is_gone_is_a_gone_link():
    # a still forwards to c directly, as it did when c was beside it, but c
    # is now out of earshot: the route is stale.
    hops = {"a": {"c": "c"}}
    assert classify_pair(hops, _delivery_by(LINE), "a", "c") == "gone_link"


def test_a_route_over_a_grey_zone_link_is_a_weak_link():
    # a forwards to c over a link that still delivers some frames, just
    # under half: a choice the router made, not a radio that left.
    hops = {"a": {"c": "c"}}
    delivery = _delivery_by(LINE, weak=_edges("ac"))
    assert classify_pair(hops, delivery, "a", "c") == "weak_link"


def test_a_link_is_gone_below_gone_delivery_and_weak_from_it_up_to_half():
    hops = {"a": {"c": "c"}}

    def at(d: float):
        return lambda a, b: d if frozenset((a, b)) == frozenset("ac") else 1.0

    assert 0.0 < GONE_DELIVERY < 0.5
    assert classify_pair(hops, at(GONE_DELIVERY / 2), "a", "c") == "gone_link"
    assert classify_pair(hops, at(GONE_DELIVERY), "a", "c") == "weak_link"
    assert classify_pair(hops, at(0.49), "a", "c") == "weak_link"
    assert classify_pair(hops, at(0.5), "a", "c") == "working"


def test_a_relay_with_no_route_onward_is_a_dead_end():
    hops = {"a": {"c": "b"}, "b": {}}
    assert classify_pair(hops, _delivery_by(LINE), "a", "c") == "dead_end"


def test_relays_forwarding_back_and_forth_are_a_loop():
    hops = {"a": {"c": "b"}, "b": {"c": "a"}}
    assert classify_pair(hops, _delivery_by(LINE), "a", "c") == "loop"


def test_the_first_fault_on_the_walk_is_the_one_reported():
    # a's first hop is dead, and so is everything after it: the dead link is
    # what a packet hits first.
    hops = {"a": {"c": "x"}, "x": {}}
    assert classify_pair(hops, _delivery_by(LINE), "a", "c") == "gone_link"


def test_tally_leaves_pairs_the_geometry_has_cut_apart_out_of_the_states():
    # d hears nobody: every pair involving it is unreachable, whatever the
    # routers believe, and is counted as such rather than as a router fault.
    names = ("a", "b", "c", "d")
    hops = {
        "a": {"b": "b", "c": "b", "d": "d"},
        "b": {"a": "a", "c": "c"},
        "c": {"a": "b", "b": "b"},
        "d": {},
    }
    counts = tally(names, hops, _delivery_by(LINE))
    assert counts["unreachable"] == 6
    assert counts["working"] == 6
    assert sum(counts[s] for s in PAIR_STATES) == 6
    assert set(counts) == {*PAIR_STATES, "unreachable"}


def test_every_speed_draws_the_same_field_and_routes():
    slow, fast = (draw_at_speed(3, s) for s in (2.0, 20.0))
    assert slow.names == fast.names
    assert slow.radio == fast.radio
    moving = [
        (a, b)
        for a, b in zip(slow.mobilities, fast.mobilities)
        if isinstance(a, Waypoints)
    ]
    assert moving, "the sweep's fields must have movers"
    for a, b in moving:
        assert a.points == b.points
        assert (a.speed_m_s, b.speed_m_s) == (2.0, 20.0)


def test_the_static_twin_freezes_every_radio_where_it_started():
    draw = draw_at_speed(3, 10.0)
    twin = static_twin(draw)
    assert twin.names == draw.names and twin.radio == draw.radio
    assert all(isinstance(m, Static) for m in twin.mobilities)
    assert [m.position(0.0) for m in twin.mobilities] == [
        m.position(0.0) for m in draw.mobilities
    ]


def test_speed_zero_is_the_static_twin():
    assert SPEEDS_M_S[0] == 0.0
    draw = draw_at_speed(3, 0.0)
    assert all(isinstance(m, Static) for m in draw.mobilities)
    assert draw == static_twin(draw_at_speed(3, 10.0))


def _half_delivery_range_m(radio: FreeSpacePathLoss) -> float:
    midpoint = (radio.rssi_floor_dbm + radio.rssi_ceiling_dbm) / 2
    budget_db = radio.tx_power_dbm + radio.rx_gain_dbi - midpoint
    return 10 ** ((budget_db - radio.path_loss_db(1.0)) / 20)


def _line_field(mover: Waypoints | None = None) -> FieldDraw:
    radio = FreeSpacePathLoss(tx_power_dbm=14.0, noise_sigma_db=0.5)
    reach = _half_delivery_range_m(radio)
    spacing = 0.6 * reach
    mobilities = [Static(Vec3(i * spacing, 0.0, 2.0)) for i in range(3)]
    if mover is not None:
        mobilities[2] = mover
    return FieldDraw(
        seed=0,
        side_m=3 * spacing,
        names=("n0", "n1", "n2"),
        mobilities=tuple(mobilities),
        radio=radio,
    )


def test_a_converged_static_line_holds_only_working_routes():
    run = run_field(
        _line_field(),
        (200, 2000),
        speed_m_s=0.0,
        end_s=30.0,
        # On 45% of schedules n0 and n2, which hear 38% of each other's frames
        # across the line, use that weak link now and then. Not on this one.
        mac_seed=5,
    )
    assert run.unreachable == 0
    # Six ordered pairs, judged every 0.5 s over the 10 s after warm-up.
    assert run.reachable == 6 * 20
    assert run.states["working"] == run.reachable
    assert run.working_share == 1.0


def test_a_radio_driven_out_of_reach_is_counted_unreachable_not_broken():
    radio = _line_field().radio
    reach = _half_delivery_range_m(radio)
    far = Vec3(20 * reach, 0.0, 2.0)
    start = _line_field().mobilities[2].position(0.0)
    # Leaves at once, fast, and is out of everyone's reach well before the
    # measured window opens.
    mover = Waypoints((start, far), speed_m_s=reach, loop="once")
    run = run_field(_line_field(mover), (200, 2000), speed_m_s=reach, end_s=30.0)
    assert run.unreachable > 0
    assert run.reachable > 0
    # Of the pairs still in reach (n0 and n1, both ways), every one works.
    assert run.states["working"] == run.reachable


def test_the_deep_population_draws_deeper_fields_than_the_default():
    # The default ranges are mostly one or two hops deep, where few routes
    # have a relay to lose; the deep population is what a moving relay is
    # measured on.
    assert set(FIELDS) == {"default", "deep"}
    depth = {
        name: sorted(
            draw_at_speed(seed, 0.0, field=name).hop_diameter() for seed in range(8)
        )
        for name in FIELDS
    }
    assert depth["deep"][len(depth["deep"]) // 2] >= 3
    assert (
        depth["deep"][len(depth["deep"]) // 2]
        > depth["default"][len(depth["default"]) // 2]
    )


def test_a_seed_draws_its_field_from_the_population_it_names():
    assert draw_at_speed(3, 10.0) == draw_at_speed(3, 10.0, field="default")
    assert draw_at_speed(3, 10.0, field="deep") != draw_at_speed(3, 10.0)


@pytest.mark.parametrize("mac_offset", [0, 1000])
def test_the_sweep_draws_each_seeds_ogm_schedule_from_that_seed(mac_offset):
    # wf-zywu: with the fixed MACs every seed ran each node on one schedule.
    # Every speed of a seed shares its schedule, so a speed is still compared
    # with the static twin on the same dice.
    runs, _ = run_sweep(
        seeds=(0, 1),
        speeds=(0.0, 20.0),
        schedules=((200, 2000),),
        fields=("deep",),
        end_s=30.0,
        mac_offset=mac_offset,
    )
    assert runs == [
        run_field(
            draw_at_speed(seed, speed, field="deep"),
            (200, 2000),
            speed_m_s=speed,
            field="deep",
            end_s=30.0,
            mac_seed=seed + mac_offset,
        )
        for seed in (0, 1)
        for speed in (0.0, 20.0)
    ]


def test_a_mac_seed_changes_what_a_field_does():
    def run(**kw):
        draw = draw_at_speed(0, 20.0, field="deep")
        return run_field(draw, (200, 2000), speed_m_s=20.0, end_s=30.0, **kw)

    assert run(mac_seed=0) == run(mac_seed=0)
    assert run(mac_seed=0) == run()  # the field's own seed is the default
    assert run(mac_seed=0) != run(mac_seed=1000)


def _mobile(speed: float, working: int, dead: int, seed: int = 0) -> Mobile:
    states = dict.fromkeys(PAIR_STATES, 0)
    states["working"] = working
    states["gone_link"] = dead
    return Mobile(
        seed=seed,
        field="default",
        nodes=6,
        speed_m_s=speed,
        trickle_ms=(200, 2000),
        states=states,
        unreachable=0,
        frames_per_radio_s=1.0,
    )


def test_summarise_gives_a_median_share_per_schedule_and_speed():
    runs = [
        _mobile(0.0, 10, 0, seed=0),
        _mobile(0.0, 8, 2, seed=1),
        _mobile(10.0, 5, 5, seed=0),
        _mobile(10.0, 7, 3, seed=1),
        _mobile(10.0, 9, 1, seed=2),
    ]
    rows = {(r.field, r.trickle_ms, r.speed_m_s): r for r in summarise(runs)}
    rows = {k[1:]: v for k, v in rows.items() if k[0] == "default"}
    assert rows[((200, 2000), 0.0)].median_working_share == pytest.approx(0.9)
    assert rows[((200, 2000), 10.0)].median_working_share == pytest.approx(0.7)
    assert rows[((200, 2000), 10.0)].runs == 3
    # Pooled over every run's pair-samples, so a field's weight is its size.
    assert rows[((200, 2000), 10.0)].shares["gone_link"] == pytest.approx(9 / 30)


def test_showcase_names_the_sweep_and_charts_every_schedule():
    runs = [
        dataclasses.replace(_mobile(s, 10 - int(s / 5), int(s / 5), seed=i), field=f)
        for f in FIELDS
        for i in range(3)
        for s in SPEEDS_M_S
    ]
    data = showcase_dict(showcase(runs, seeds=3))
    assert data["slug"] == "mobility-sweep"
    assert data["charts"][0]["series"]
    assert len(data["table"]) == 1 + len(summarise(runs))


def test_movement_share_counts_the_faults_a_still_field_cannot_explain():
    # Over the full sweep, loops grew with speed more than gone links did
    # on the default fields (0.2% -> 1.4% at 20 m/s), so the cost of
    # movement is every fault a stale table makes, not gone links alone.
    states = dict.fromkeys(PAIR_STATES, 0)
    states.update(working=90, weak_link=4, gone_link=3, dead_end=1, loop=2)
    run = dataclasses.replace(_mobile(20.0, 0, 0), states=states)
    (row,) = summarise([run])
    assert MOVEMENT_FAULTS == ("gone_link", "dead_end", "loop")
    # The weak link is the router's path choice, which a still field makes
    # too: it is not counted.
    assert row.movement_share == pytest.approx(6 / 100)


def test_the_showcase_quotes_what_movement_costs_at_the_fastest_speed():
    def run(speed: float, loops: int) -> Mobile:
        states = dict.fromkeys(PAIR_STATES, 0)
        states.update(working=100 - loops, loop=loops)
        return dataclasses.replace(_mobile(speed, 0, 0), states=states)

    data = showcase_dict(showcase([run(0.0, 1), run(20.0, 4)], seeds=1))
    stale = data["headlines"][2]
    assert stale["value"] == "4.0%"
    assert "1.0%" in stale["detail"]


STILL_LOOP_SEEDS = range(6)
"""Seeds the still-field loop ceiling is checked over: the first six, which
take 12-35 s for both populations together, depending on the machine."""

STILL_LOOP_CEILING = {"default": 0.0015, "deep": 0.0029}
"""Most of the reachable pair-samples a still field may spend in a loop,
pooled over `STILL_LOOP_SEEDS`, per population.

#289 cut the loops of #286 (three or more radios picking each other while
nothing moves) but did not remove them all. This ceiling pins that fix: a
router change that brings the loops back fails here. Design 47 (proposed,
#295) would accept the remaining loops as transient and bounded by TTL,
and would rest on this number, but the pin holds whichever way that goes.

Measured at `1a31ad26` (default schedule, judged every `SAMPLE_MS` from
`WARMUP_S` to `END_S`, every run deterministic for its seed):

| population | seeds | with #289 | before #289 (`95f43df5`) |
|------------|-------|-----------|--------------------------|
| default    | 0-5   | 0.035%    | 0.49%                    |
| deep       | 0-5   | 0.067%    | 0.38%                    |
| default    | 0-29  | 0.013%    | 0.21%                    |
| deep       | 0-29  | 0.100%    | 0.87%                    |

Design 41 (wf-227) raised these loops to 0.078% (default) and 0.244% (deep) on
seeds 0-5, because its ranking steps with every OGM and nodes moved after they
had advertised the old next hop. Since a node holds to the route it advertised
(wf-l00p, design 47 section 11) it is 0.021% and 0.098% there, and 0.020% and
0.218% on seeds 0-39.

Design 62 (wf-q7ne) moved the default value to 0.045% on seeds 0-5, while on
seeds 0-39 it stayed level: 0.022% against 0.020%, a change per field of +0.013
+-0.029 points. Six fields say little about a change this size, so judge a
router change on forty or more.

Design 43 (wf-230) keeps a record's best four paths instead of its first four.
On the fixed schedule this test runs, seeds 0-5 now give 0.097% (default) and
0.192% (deep), and each ceiling is about 1.5 times that. Both still catch a
return of the loops #289 fixed (0.49% and 0.38%). Neither catches design 41's
(0.078% and 0.244%) any more.

On drawn schedules, seeds 0-39, the default rise is not resolved (0.020% to
0.038%) and the deep one is 0.130% to 0.406%, while working routes there went
from 72.0% to 77.8%. The new loops are two radios naming each other for up to
2 s. They cost under 0.1 points of delivery, and no rule tried won it back, so
the ceilings stay (wf-cims, closed without a fix)."""


@pytest.mark.parametrize("field", sorted(STILL_LOOP_CEILING))
def test_a_still_field_loops_no_more_than_it_did_with_289(field):
    runs = [
        run_field(
            draw_at_speed(seed, 0.0, field=field),
            (200, 2000),
            speed_m_s=0.0,
            field=field,
            mac_seed=FIXED_MACS,  # what the ceilings were measured on
        )
        for seed in STILL_LOOP_SEEDS
    ]
    loops = sum(r.states["loop"] for r in runs)
    reachable = sum(r.reachable for r in runs)
    assert loops / reachable <= STILL_LOOP_CEILING[field], (
        f"{field} fields, seeds {STILL_LOOP_SEEDS.start}-"
        f"{STILL_LOOP_SEEDS.stop - 1}: {loops} of {reachable} reachable "
        f"pair-samples looped ({100 * loops / reachable:.3f}%)"
    )


MOVING_LOOP_SPEED_M_S = 20.0
"""The speed the moving-field loop ceiling is checked at: the sweep's fastest,
where tables disagree most while a change propagates."""

MOVING_LOOP_CEILING = {"default": 0.0006, "deep": 0.0035}
"""Most of the reachable pair-samples a field whose movers drive at
`MOVING_LOOP_SPEED_M_S` may spend in a loop, pooled over `STILL_LOOP_SEEDS`,
default schedule, per population.

Before #289, loops were most of what speed added on default fields (seeds
0-39: 0.2% still, 1.4% at 20 m/s). With #289 a moving field loops about as
rarely as a still one, so what movement costs is gone links, not loops. This
ceiling pins that, as `STILL_LOOP_CEILING` pins the still half.

Measured at `8154e188` (seeds 0-5) and before #289 (`libs/` at `95f43df5`):

| population | with #289           | before #289          |
|------------|---------------------|----------------------|
| default    | 0.011% (20/186400)  | 1.130% (2106/186400) |
| deep       | 0.068% (119/174886) | 1.324% (2316/174886) |

Seeds 0-39 with #289: 0.016% on default fields and 0.090% on deep ones.

Designs 34 and 41 raised that to 0.126% and 0.214% on seeds 0-5, and 0.069% and
0.344% on seeds 0-39. Since wf-l00p (design 47 section 11) it is 0.038% and
0.253% on seeds 0-5, and 0.027% and 0.229% on seeds 0-39.

The deep value rose on these six seeds while it fell by a third on forty, and by
a quarter on seeds 40-79, so six deep moving fields say little about a change
this size. Their ceiling only catches a return of what #289 fixed; judge a
router change on the forty seeds. Each ceiling is 1.4-1.6 times its seeds 0-5
value."""


@pytest.mark.parametrize("field", sorted(MOVING_LOOP_CEILING))
def test_a_moving_field_loops_no_more_than_it_did_with_289(field):
    runs = [
        run_field(
            draw_at_speed(seed, MOVING_LOOP_SPEED_M_S, field=field),
            (200, 2000),
            speed_m_s=MOVING_LOOP_SPEED_M_S,
            field=field,
            mac_seed=FIXED_MACS,  # what the ceilings were measured on
        )
        for seed in STILL_LOOP_SEEDS
    ]
    loops = sum(r.states["loop"] for r in runs)
    reachable = sum(r.reachable for r in runs)
    assert loops / reachable <= MOVING_LOOP_CEILING[field], (
        f"{field} fields at {MOVING_LOOP_SPEED_M_S:.0f} m/s, seeds "
        f"{STILL_LOOP_SEEDS.start}-{STILL_LOOP_SEEDS.stop - 1}: {loops} of "
        f"{reachable} reachable pair-samples looped ({100 * loops / reachable:.3f}%)"
    )
