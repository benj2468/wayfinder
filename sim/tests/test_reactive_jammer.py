"""Reactive jammers: noise keyed by what the jammer hears (roadmap 1.3).

A reactive jammer listens on the links it targets and keys up only when it
hears a frame start, `reaction_s` later, for `hold_s`. Against frames whose
airtime outlasts its reaction it denies as much as a continuous jammer while
radiating only when there is traffic to deny. Against frames shorter than its
reaction, or on an uncontended link where a frame has no airtime at all, it
cannot catch the frame that triggered it. These tests pin both sides.
"""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss, PerfectWire
from wayfinder_sim.interference import Jammer, ReactiveJammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import FIXED_MACS, Simulation
from wayfinder_sim.topology import pair, shared_lan

TRICKLE = (200, 2000)
RADIO = FreeSpacePathLoss(tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0)
HERE = Static(Vec3())
BESIDE_B = Static(Vec3(210.0, 0.0, 0.0))
WINDOW = (6.0, 10.0)
SLOW = Medium(phy=FixedRate(10_000))


def _reactive(**kw) -> ReactiveJammer:
    kw.setdefault("mobility", HERE)
    kw.setdefault("power_dbm", 20.0)
    return ReactiveJammer("r", **kw)


# --- the trigger --------------------------------------------------------------


def test_a_heard_frame_keys_it_up_after_its_reaction_for_its_hold():
    j = _reactive(reaction_s=0.002, hold_s=0.010)
    assert not j.is_active(1.0)
    assert j.hear(1.0, -50.0)
    assert not j.is_active(1.001)
    assert j.is_active(1.002)
    assert j.is_active(1.011)
    assert not j.is_active(1.012)
    assert j.triggers == 1


def test_a_frame_below_its_sensitivity_is_not_heard():
    j = _reactive(sense_dbm=-80.0)
    assert not j.hear(1.0, -85.0)
    assert j.triggers == 0
    assert j.on_time_s(0.0, 10.0) == 0.0


def test_it_only_listens_inside_its_active_window():
    j = _reactive(active=(5.0, 6.0))
    assert not j.hear(4.9, -50.0)
    assert not j.hear(6.0, -50.0)
    assert j.hear(5.5, -50.0)


def test_a_burst_is_cut_at_the_end_of_its_window():
    j = _reactive(reaction_s=0.0, hold_s=1.0, active=(5.0, 6.0))
    j.hear(5.5, -50.0)
    assert j.on_time_s(0.0, 10.0) == pytest.approx(0.5)


def test_it_is_deaf_while_it_jams_and_cannot_extend_its_own_burst():
    j = _reactive(reaction_s=0.001, hold_s=0.010)
    assert j.hear(1.0, -50.0)
    assert not j.hear(1.005, -50.0)  # its own noise drowns the frame out
    # Between triggering and keying up it is still listening, but a second
    # frame then would only key it up for a burst it is already committed to.
    assert not j.hear(1.0005, -50.0)
    assert j.hear(1.02, -50.0)  # off again: listening
    assert j.triggers == 2
    assert j.on_time_s(0.0, 2.0) == pytest.approx(0.020)


def test_overlap_and_energy_follow_its_bursts():
    j = _reactive(power_dbm=30.0, reaction_s=0.001, hold_s=0.010)  # 1 W
    j.hear(1.0, -50.0)
    j.hear(2.0, -50.0)
    assert not j.overlaps(0.0, 1.0)
    assert j.overlaps(0.9, 1.0015)
    assert not j.overlaps(1.011, 1.9)
    assert j.overlaps(1.5, 3.0)
    for t in (1.0, 1.001, 1.005, 1.011, 2.0005, 2.002):
        assert j.overlaps(t, t) == j.is_active(t)
    assert j.on_time_s(0.0, 10.0) == pytest.approx(0.020)
    assert j.on_time_s(1.005, 2.003) == pytest.approx(0.006 + 0.002)
    assert j.energy_j(0.0, 10.0) == pytest.approx(0.020)


def test_its_timing_is_validated():
    for bad in ({"reaction_s": -0.001}, {"hold_s": 0.0}, {"hold_s": -1.0}):
        with pytest.raises(ValueError):
            _reactive(**bad)
    with pytest.raises(TypeError):
        _reactive(links="a-b")


# --- against a mesh -----------------------------------------------------------


def _run_pair(jammer, medium: Medium | None = SLOW):
    """`a` streams to `b`, 200 m apart; at 10 kbit/s every frame is tens of
    milliseconds long. Returns the stream's `Flow` and the denials."""
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    links = shared_lan(["a", "b"], RADIO, medium=medium)
    sim = Simulation(nodes, links, seed=0, mac_seed=FIXED_MACS)
    flow = sim.stream("a", "b", rate_hz=2, start_s=3.0, duration_s=10.0)
    sim.add_jammer(jammer)
    sim.run(until_s=14.0)
    assert flow.delivery_ratio(3.0, 5.9) == 1.0
    return flow, sim.radio_stats("a").jammed + sim.radio_stats("b").jammed


def test_reacting_inside_a_frame_denies_it_for_a_fraction_of_the_energy():
    continuous = Jammer("c", mobility=BESIDE_B, power_dbm=20.0, active=WINDOW)
    reactive = ReactiveJammer(
        "r",
        mobility=BESIDE_B,
        power_dbm=20.0,
        active=WINDOW,
        reaction_s=0.001,
        hold_s=0.005,
    )
    flow_c, denied_c = _run_pair(continuous)
    flow_r, denied_r = _run_pair(reactive)

    assert flow_c.delivery_ratio(6.5, 9.9) == 0.0
    assert flow_r.delivery_ratio(6.5, 9.9) == 0.0
    assert denied_r > 0
    assert reactive.triggers > 0
    per_denial_c = continuous.energy_j(0.0, 14.0) / denied_c
    per_denial_r = reactive.energy_j(0.0, 14.0) / denied_r
    assert per_denial_r < per_denial_c / 10.0


def test_reacting_slower_than_a_frame_lasts_lets_it_through():
    slow = ReactiveJammer(
        "r",
        mobility=BESIDE_B,
        power_dbm=20.0,
        active=WINDOW,
        reaction_s=0.200,  # far longer than any frame at 10 kbit/s
        hold_s=0.005,
    )
    flow, _ = _run_pair(slow)
    assert slow.triggers > 0
    ratio = flow.delivery_ratio(6.5, 9.9)
    assert ratio is not None and ratio > 0.8


def test_on_an_uncontended_link_it_cannot_catch_the_frame_that_keyed_it():
    reactive = ReactiveJammer(
        "r",
        mobility=BESIDE_B,
        power_dbm=20.0,
        active=WINDOW,
        reaction_s=0.001,
        hold_s=0.005,
    )
    flow, _ = _run_pair(reactive, medium=None)
    assert reactive.triggers > 0
    ratio = flow.delivery_ratio(6.5, 9.9)
    assert ratio is not None and ratio > 0.8


def test_a_jammer_that_hears_nothing_radiates_nothing():
    deaf = ReactiveJammer(
        "r",
        mobility=BESIDE_B,
        power_dbm=20.0,
        active=WINDOW,
        sense_dbm=0.0,  # no frame here arrives this strong
    )
    flow, denied = _run_pair(deaf)
    assert deaf.triggers == 0
    assert denied == 0
    assert deaf.energy_j(0.0, 14.0) == 0.0
    assert flow.delivery_ratio(6.5, 9.9) == 1.0


def test_one_reactive_jammer_cannot_serve_two_simulations():
    j = _reactive(mobility=BESIDE_B, active=WINDOW)
    _run_pair(j)
    with pytest.raises(ValueError):
        _run_pair(j)


def test_it_hears_only_the_links_it_targets():
    """Two links side by side: `a-b` within earshot, `c-d` far beyond it.
    The jammer on `c-d` sits beside `a-b`'s loud frames and must not hear
    them, which only the link filter in the mesh glue can explain."""
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("c", mobility=Static(Vec3(1e6, 0.0, 0.0)), trickle=TRICKLE),
        Node("d", mobility=Static(Vec3(1e6 + 200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    links = shared_lan(["a", "b"], RADIO, medium=SLOW) + shared_lan(
        ["c", "d"], RADIO, medium=SLOW
    )
    on_ab = ReactiveJammer(
        "ab", mobility=BESIDE_B, power_dbm=20.0, active=WINDOW, links=("a-b",)
    )
    on_cd = ReactiveJammer(
        "cd", mobility=BESIDE_B, power_dbm=20.0, active=WINDOW, links=("c-d",)
    )
    sim = Simulation(nodes, links, seed=0, mac_seed=FIXED_MACS)
    sim.stream("a", "b", rate_hz=2, start_s=3.0, duration_s=10.0)
    sim.stream("c", "d", rate_hz=2, start_s=3.0, duration_s=10.0)
    sim.add_jammer(on_ab)
    sim.add_jammer(on_cd)
    sim.run(until_s=14.0)
    assert on_ab.triggers > 0
    assert on_cd.triggers == 0
    assert on_cd.energy_j(0.0, 14.0) == 0.0


def test_on_a_link_with_no_rssi_it_hears_nothing_and_radiates_nothing():
    """A channel that reports no RSSI (`PerfectWire`) cannot be jammed, so a
    reactive jammer must not key up on it either: energy charged there would
    read as an infinite cost per denial on a link jamming does not model."""
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    links = [pair("a", "b", PerfectWire())]
    j = ReactiveJammer(
        "r", mobility=BESIDE_B, power_dbm=20.0, active=WINDOW, hold_s=1.0
    )
    sim = Simulation(nodes, links, seed=0, mac_seed=FIXED_MACS)
    flow = sim.stream("a", "b", rate_hz=50, start_s=3.0, duration_s=10.0)
    sim.add_jammer(j)
    sim.run(until_s=14.0)
    assert j.triggers == 0
    assert j.energy_j(0.0, 14.0) == 0.0
    assert flow.delivery_ratio(6.5, 9.9) == 1.0
