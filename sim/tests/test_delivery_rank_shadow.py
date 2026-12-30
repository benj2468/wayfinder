"""Pins `sim/scenarios/delivery_rank_shadow.py`: which next hop a source would
take if it ranked its paths by delivery reports, and what that is worth."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from delivery_rank_shadow import (
    ARMS,
    Candidate,
    Window,
    choose,
    decide,
    gain_interval,
    run_episode,
    summarise,
    walk,
)
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.insider import ReportDropper
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import path

SEED = 2
"""A seven-radio field whose busiest relay carries most of the traffic."""


def test_without_a_verdict_the_route_never_moves():
    # `c` has the higher advertised TQ, but the router ranked `b` above it for
    # reasons Python cannot read. The shadow must not call that a move.
    paths = [Candidate("b", 180), Candidate("c", 220)]
    assert choose(paths, "b", {}) == "b"
    assert choose(paths, "b", {"b": 1.0}) == "b"


def test_a_hop_that_loses_data_gives_way_to_a_lower_tq():
    paths = [Candidate("b", 200), Candidate("c", 120)]
    assert choose(paths, "b", {"b": 0.7}) == "b"
    assert choose(paths, "b", {"b": 0.5}) == "c"


def test_a_failed_alternative_is_not_taken():
    paths = [Candidate("b", 200), Candidate("c", 190), Candidate("d", 150)]
    assert choose(paths, "b", {"b": 0.0, "c": 0.0}) == "d"
    assert choose(paths, "b", dict.fromkeys("bcd", 0.0)) == "b"


def test_a_walk_follows_each_relays_own_choice():
    paths = {
        "b": [Candidate("c", 200)],
        "c": [Candidate("z", 220)],
    }
    assert walk("a", "b", "z", {"b": "c", "c": "z"}, paths) == ("a", "b", "c", "z")
    assert walk("a", "z", "z", {}, {}) == ("a", "z")
    # `b` has no route.
    assert walk("a", "b", "z", {}, {}) is None


def test_a_relay_never_hands_a_packet_straight_back():
    # `b`'s best path leads back to `a`, so it takes its next best (design 62).
    paths = {"b": [Candidate("a", 200), Candidate("c", 90), Candidate("d", 80)]}
    hops = {"b": "a", "c": "z", "d": "z"}
    assert walk("a", "b", "z", hops, paths) == ("a", "b", "c", "z")
    assert walk("a", "b", "z", hops, {"b": [Candidate("a", 200)]}) is None


def test_a_loop_is_no_route():
    paths = {n: [Candidate("x", 1)] for n in "bcd"}
    assert walk("a", "b", "z", {"b": "c", "c": "d", "d": "b"}, paths) is None


@pytest.fixture(scope="module")
def episodes():
    return {arm: run_episode(SEED, 1, arm) for arm in ARMS}


def test_every_arm_streams_the_same_pairs_past_the_same_radios(episodes):
    assert len({(e.flows, e.captured) for e in episodes.values()}) == 1
    (captured,) = episodes["honest"].captured
    assert all(captured not in pair for pair in episodes["honest"].flows)


def test_moving_on_an_honest_field_costs_little(episodes):
    honest = summarise([episodes["honest"]], "ratio")
    assert honest.delivered > 0.9
    assert honest.with_factor == pytest.approx(honest.in_use, abs=0.02)


def test_the_expected_delivery_matches_what_arrived(episodes):
    # The yardstick: if the walk and the link averages were wrong, the figure
    # for the route the factor would pick would mean nothing.
    for arm, episode in episodes.items():
        row = summarise([episode], "ratio")
        assert row.in_use == pytest.approx(row.delivered, abs=0.08), arm


def test_the_router_itself_leaves_a_radio_that_drops_data(episodes):
    # Design 71: it ranks a failing hop last, so the rule has nothing to add.
    # The router before that delivered 0.51 here.
    row = summarise([episodes["drops data"]], "failing")
    assert row.delivered > 0.65
    assert row.moved == 0


def test_only_a_failing_hop_moves_a_flow_under_the_failing_rule(episodes):
    honest = [episodes["honest"]]
    assert summarise(honest, "failing").moved < summarise(honest, "ratio").moved


def test_a_radio_that_drops_only_reports_costs_the_flows_nothing_today(episodes):
    honest, dropper = episodes["honest"], episodes["drops reports"]
    assert dropper.delivered == pytest.approx(honest.delivered, abs=0.02)
    # It carries data, so its routes are worth what the channel gives them.
    row = summarise([dropper], "ratio")
    assert row.in_use == pytest.approx(row.delivered, abs=0.08)


def test_a_partial_dropper_costs_about_its_share_of_what_crosses_it(episodes):
    for arm, share in (("waits, drops 25%", 0.25), ("waits, drops 3 of 8", 0.375)):
        episode = episodes[arm]
        crossing = [d.from_captured for d in episode.decisions]
        lost = episodes["honest"].delivered - episode.delivered
        assert lost == pytest.approx(share * sum(crossing) / len(crossing), abs=0.08)


BY_NUMBER_3 = ReportDropper(drop_fraction=3 / 8, by_number=True)
BY_NUMBER_4 = ReportDropper(drop_fraction=4 / 8, by_number=True)
BY_CHANCE = ReportDropper(drop_fraction=0.25)


@pytest.mark.parametrize(
    ("first", "second", "passes"),
    [
        # The same frames of every eight, so the second finds nothing to drop.
        (BY_NUMBER_3, BY_NUMBER_3, 5 / 8),
        (BY_NUMBER_3, BY_NUMBER_4, 4 / 8),
        (BY_NUMBER_3, BY_CHANCE, 5 / 8 * 0.75),
        (BY_CHANCE, BY_CHANCE, 0.75**2),
    ],
)
def test_two_droppers_on_one_route_are_worth_what_passes_both(first, second, passes):
    names = ["hq", "near", "far", "team"]
    sim = Simulation(
        [Node(n, track_data=True) for n in names], path(names, PerfectWire()), seed=0
    )
    flow = sim.stream("team", "hq", rate_hz=20.0, start_s=20.0, duration_s=60.0)
    sim.misbehave("far", first, at_s=15.0)
    sim.misbehave("near", second, at_s=15.0)
    sim.run(until_s=82.0)
    (decision,) = decide(sim, [("team", "hq")], frozenset({"near", "far"}))
    assert decision.in_use == pytest.approx(passes)
    assert flow.delivery_ratio() == pytest.approx(passes, abs=0.04)


def test_a_late_window_measures_only_the_late_packets():
    window = Window(30.0, 40.0)
    episode = run_episode(SEED, 1, "honest", window=window)
    # Twenty packets a flow, and the two ends of the window.
    assert len(episode.decisions) == pytest.approx(20 * len(episode.flows), abs=16)


def test_an_episode_is_the_same_twice(episodes):
    assert run_episode(SEED, 1, "drops data") == episodes["drops data"]


def test_two_rules_are_compared_on_the_same_fields(episodes):
    # One field, so the interval is that field's own difference.
    ran = [episodes["drops data"]]
    ahead = summarise(ran, "failing").with_factor - summarise(ran, "ratio").with_factor
    assert gain_interval(ran, "failing", over="ratio") == pytest.approx((ahead, ahead))
