"""Pulsed jammers and what jamming costs the attacker (roadmap 1.3).

A pulsed jammer keys up for `on_s` out of every `period_s`. Against a frame
longer than the period every frame still meets a pulse, so it denies as
much as a continuous jammer for a fraction of the energy. These tests pin
that schedule and the energy accounting that makes the comparison.
"""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Jammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import FIXED_MACS, Simulation
from wayfinder_sim.topology import shared_lan

# Slow enough that OGMs leave a 10 kbit/s link clean before the jammer.
TRICKLE = (200, 2000)
RADIO = FreeSpacePathLoss(tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0)
HERE = Static(Vec3())


def _pulsed(**kw) -> Jammer:
    return Jammer("j", mobility=HERE, power_dbm=20.0, **kw)


# --- the schedule -----------------------------------------------------------


def test_a_pulsed_jammer_is_on_only_for_the_head_of_each_period():
    j = _pulsed(pulse=(1.0, 0.25))
    assert j.is_active(0.0)
    assert j.is_active(0.2)
    assert not j.is_active(0.25)
    assert not j.is_active(0.9)
    assert j.is_active(1.0)
    assert j.is_active(7.1)
    assert not j.is_active(7.5)


def test_pulses_are_phased_from_the_start_of_the_active_window():
    j = _pulsed(pulse=(1.0, 0.25), active=(10.5, 20.0))
    assert not j.is_active(10.4)
    assert j.is_active(10.5)
    assert not j.is_active(11.0)
    assert j.is_active(11.6)
    assert not j.is_active(20.5)  # window over, though a pulse would be on


def test_an_interval_overlaps_a_pulsed_jammer_only_if_it_meets_a_pulse():
    j = _pulsed(pulse=(1.0, 0.25))
    assert j.overlaps(0.1, 0.1)
    assert not j.overlaps(0.3, 0.9)  # entirely in the gap
    assert j.overlaps(0.3, 1.0)  # reaches the next pulse's first instant
    assert j.overlaps(0.9, 1.1)
    assert j.overlaps(0.3, 5.0)
    # Instant queries agree with is_active.
    for t in (0.0, 0.25, 0.5, 1.0, 1.24, 1.25):
        assert j.overlaps(t, t) == j.is_active(t)


def test_a_pulse_past_the_window_end_does_not_count_as_overlap():
    j = _pulsed(pulse=(1.0, 0.25), active=(0.0, 2.0))
    assert not j.overlaps(1.5, 2.0)  # the pulse at 2.0 is outside the window
    assert not j.overlaps(1.5, 3.0)


def test_pulse_shapes_are_validated():
    for bad in ((0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (1.0, 1.5), (-1.0, 0.5)):
        with pytest.raises(ValueError):
            _pulsed(pulse=bad)


# --- what it costs ----------------------------------------------------------


def test_a_continuous_jammer_is_on_for_the_whole_interval_it_is_asked_about():
    j = _pulsed()
    assert j.on_time_s(2.0, 5.0) == pytest.approx(3.0)
    windowed = _pulsed(active=(3.0, 4.0))
    assert windowed.on_time_s(0.0, 10.0) == pytest.approx(1.0)
    assert windowed.on_time_s(3.5, 10.0) == pytest.approx(0.5)
    assert windowed.on_time_s(5.0, 10.0) == 0.0


def test_a_pulsed_jammer_is_on_for_its_duty_cycle_counting_partial_pulses():
    j = _pulsed(pulse=(1.0, 0.25))
    assert j.on_time_s(0.0, 4.0) == pytest.approx(1.0)
    assert j.on_time_s(0.1, 0.2) == pytest.approx(0.1)
    assert j.on_time_s(0.5, 0.9) == 0.0
    assert j.on_time_s(0.2, 1.1) == pytest.approx(0.05 + 0.1)
    windowed = _pulsed(pulse=(1.0, 0.25), active=(10.5, 12.6))
    assert windowed.on_time_s(0.0, 100.0) == pytest.approx(0.25 + 0.25 + 0.1)


def test_energy_is_radiated_power_times_time_on():
    j = Jammer("j", mobility=HERE, power_dbm=30.0)  # 1 W
    assert j.energy_j(0.0, 2.0) == pytest.approx(2.0)
    pulsed = Jammer("j", mobility=HERE, power_dbm=30.0, pulse=(0.01, 0.001))
    assert pulsed.energy_j(0.0, 2.0) == pytest.approx(0.2)


def test_on_time_of_an_empty_or_reversed_interval_is_refused():
    with pytest.raises(ValueError):
        _pulsed().on_time_s(5.0, 4.0)


# --- against a mesh ---------------------------------------------------------


def _run_pair(jammer: Jammer):
    """A two-node contended link at 10 kbit/s, so every frame is tens of
    milliseconds long, jammed from beside `b`; returns the stream's `Flow`
    and how many receptions the jammer denied."""
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    links = shared_lan(["a", "b"], RADIO, medium=Medium(phy=FixedRate(10_000)))
    sim = Simulation(nodes, links, seed=0, mac_seed=FIXED_MACS)
    flow = sim.stream("a", "b", rate_hz=2, start_s=3.0, duration_s=10.0)
    sim.add_jammer(jammer)
    sim.run(until_s=14.0)
    assert flow.delivery_ratio(3.0, 5.9) == 1.0
    return flow, sim.radio_stats("a").jammed + sim.radio_stats("b").jammed


def _jammed_pair(jammer: Jammer) -> tuple[object, int]:
    flow, denied = _run_pair(jammer)
    assert flow.delivery_ratio(6.5, 9.9) == 0.0
    assert denied > 0
    return flow, denied


def test_pulses_shorter_than_a_frame_deny_as_much_for_a_tenth_of_the_energy():
    beside_b = Static(Vec3(210.0, 0.0, 0.0))
    window = (6.0, 10.0)
    continuous = Jammer("c", mobility=beside_b, power_dbm=20.0, active=window)
    # 1 ms on in every 10 ms: every frame (>= 10 ms of airtime) meets a pulse.
    pulsed = Jammer(
        "p", mobility=beside_b, power_dbm=20.0, active=window, pulse=(0.01, 0.001)
    )
    _, denied_c = _jammed_pair(continuous)
    _, denied_p = _jammed_pair(pulsed)

    assert denied_p == denied_c
    per_denial_c = continuous.energy_j(0.0, 14.0) / denied_c
    per_denial_p = pulsed.energy_j(0.0, 14.0) / denied_p
    assert per_denial_p == pytest.approx(per_denial_c / 10.0)


def test_pulses_spaced_wider_than_a_frame_let_frames_through_the_gaps():
    # 10 ms on in every second: most frames fall between pulses.
    sparse = Jammer(
        "s",
        mobility=Static(Vec3(210.0, 0.0, 0.0)),
        power_dbm=20.0,
        active=(6.0, 10.0),
        pulse=(1.0, 0.01),
    )
    flow, _ = _run_pair(sparse)
    assert flow.delivery_ratio(6.5, 9.9) > 0.5
