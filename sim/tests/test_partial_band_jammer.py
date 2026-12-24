"""Partial-band jammers: noise that covers only part of the spectrum (roadmap 1.3).

A noise jammer spreads its power evenly over the band it radiates in, and a
receiver only takes in what falls inside its own passband. So the share of a
jammer's power that reaches a reception is the overlap of the two bands over
the jammer's width. A jammer covering the whole 902-928 MHz ISM band with the
same power as one sitting on a 125 kHz LoRa channel puts 1/208 of it
(-23 dB) into that channel. One off the channel puts in nothing. This is the
trade a jammer makes against a hopping radio: concentrate the power and
miss, or spread it and be weak. These tests pin the coupling and what it
does to a link.
"""

from __future__ import annotations

import dataclasses
import math

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Jammer, ReactiveJammer, in_band_fraction
from wayfinder_sim.link import Link
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import FIXED_MACS, Simulation
from wayfinder_sim.topology import pair, shared_lan

F0 = 915.0e6
CHANNEL = (F0 - 62.5e3, F0 + 62.5e3)  # one 125 kHz LoRa channel
ISM = (902.0e6, 928.0e6)  # the US 915 MHz ISM band
NEXT_CHANNEL = (F0 + 62.5e3, F0 + 187.5e3)  # the adjacent 125 kHz channel

TRICKLE = (200, 2000)
RADIO = FreeSpacePathLoss(
    freq_hz=F0, tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
)
WINDOW = (6.0, 10.0)
SLOW = Medium(phy=FixedRate(10_000))


# --- the coupling -------------------------------------------------------------


def test_a_jammer_inside_the_passband_puts_all_its_power_in():
    narrow = (F0 - 10e3, F0 + 10e3)
    assert in_band_fraction(narrow, CHANNEL) == 1.0
    assert in_band_fraction(CHANNEL, CHANNEL) == 1.0


def test_a_wider_jammer_puts_in_only_the_share_of_its_band_the_receiver_hears():
    assert in_band_fraction(ISM, CHANNEL) == pytest.approx(125e3 / 26e6)
    # Half of a 250 kHz jammer lands in the channel.
    half = (F0 - 62.5e3, F0 + 187.5e3)
    assert in_band_fraction(half, CHANNEL) == pytest.approx(0.5)


def test_a_jammer_off_the_channel_puts_nothing_in():
    assert in_band_fraction(NEXT_CHANNEL, CHANNEL) == 0.0  # touching edges
    assert in_band_fraction((800e6, 801e6), CHANNEL) == 0.0


def test_an_unstated_band_on_either_side_couples_fully():
    # Today's behaviour: a jammer with no band, or a link with none, gets
    # every milliwatt counted.
    assert in_band_fraction(None, CHANNEL) == 1.0
    assert in_band_fraction(ISM, None) == 1.0
    assert in_band_fraction(None, None) == 1.0


def test_a_jammer_and_a_link_report_the_same_coupling():
    j = Jammer("j", mobility=Static(Vec3()), power_dbm=20.0, freq_hz=F0, band=ISM)
    assert j.in_band_fraction(CHANNEL) == in_band_fraction(ISM, CHANNEL)
    r = ReactiveJammer(
        "r", mobility=Static(Vec3()), power_dbm=20.0, freq_hz=F0, band=CHANNEL
    )
    assert r.in_band_fraction(NEXT_CHANNEL) == 0.0


# --- validation ---------------------------------------------------------------


@pytest.mark.parametrize("cls", [Jammer, ReactiveJammer])
def test_a_jammer_band_must_be_a_nonempty_span_holding_its_frequency(cls):
    for bad in ((F0, F0), (F0 + 1e3, F0 - 1e3), (-1.0, F0 + 1e3)):
        with pytest.raises(ValueError):
            cls("j", mobility=Static(Vec3()), power_dbm=20.0, freq_hz=F0, band=bad)
    # Its path loss is evaluated at `freq_hz`, so that has to be in the band
    # it radiates in.
    with pytest.raises(ValueError):
        cls("j", mobility=Static(Vec3()), power_dbm=20.0, freq_hz=2.4e9, band=ISM)


def test_a_link_band_must_be_a_nonempty_positive_span():
    for bad in ((F0, F0), (F0 + 1e3, F0 - 1e3), (0.0, F0)):
        with pytest.raises(ValueError):
            Link(("a", "b"), RADIO, band=bad)
    assert Link(("a", "b"), RADIO, band=CHANNEL).band == CHANNEL


def test_the_topology_builders_pass_a_band_through():
    assert pair("a", "b", RADIO, band=CHANNEL).band == CHANNEL
    assert shared_lan(["a", "b"], RADIO, band=CHANNEL)[0].band == CHANNEL


# --- against a mesh -----------------------------------------------------------


def _run_pair(jammer: Jammer | ReactiveJammer, *, medium: Medium | None = SLOW):
    """`a` streams to `b` 200 m away over one 125 kHz channel at 915 MHz, with
    `jammer` added; returns the stream's `Flow`, checked clean before the
    jamming window."""
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    links = shared_lan(["a", "b"], RADIO, medium=medium, band=CHANNEL)
    sim = Simulation(nodes, links, seed=0, mac_seed=FIXED_MACS)
    flow = sim.stream("a", "b", rate_hz=2, start_s=3.0, duration_s=10.0)
    sim.add_jammer(jammer)
    sim.run(until_s=14.0)
    assert flow.delivery_ratio(3.0, 5.9) == 1.0
    return flow


# 200 m past `b`: as far from `b` as `a` is, so on the channel its noise
# arrives as strong as the signal (SIR 0 dB, under the 6 dB capture margin),
# while spread over the ISM band it arrives 23 dB weaker (SIR +23 dB).
PAST_B = Static(Vec3(400.0, 0.0, 0.0))


def test_on_the_channel_a_jammer_denies_what_it_cannot_when_spread_over_the_band():
    on_channel = Jammer(
        "c", mobility=PAST_B, power_dbm=14.0, freq_hz=F0, band=CHANNEL, active=WINDOW
    )
    wideband = Jammer(
        "w", mobility=PAST_B, power_dbm=14.0, freq_hz=F0, band=ISM, active=WINDOW
    )
    assert _run_pair(on_channel).delivery_ratio(6.5, 9.9) == 0.0
    assert _run_pair(wideband).delivery_ratio(6.5, 9.9) == 1.0


def test_spread_over_the_band_it_needs_the_power_ratio_of_the_bandwidths_to_match():
    # 10*log10(26 MHz / 125 kHz) = 23.2 dB more puts as much into the channel.
    boost_db = 10.0 * math.log10((ISM[1] - ISM[0]) / (CHANNEL[1] - CHANNEL[0]))
    wideband = Jammer(
        "w",
        mobility=PAST_B,
        power_dbm=14.0 + boost_db,
        freq_hz=F0,
        band=ISM,
        active=WINDOW,
    )
    assert _run_pair(wideband).delivery_ratio(6.5, 9.9) == 0.0


@pytest.mark.parametrize("medium", [SLOW, None], ids=["contended", "uncontended"])
def test_a_jammer_off_the_channel_denies_nothing_even_beside_the_receiver(medium):
    beside_b = Static(Vec3(201.0, 0.0, 0.0))
    off = Jammer(
        "o",
        mobility=beside_b,
        power_dbm=30.0,
        freq_hz=NEXT_CHANNEL[0] + 62.5e3,
        band=NEXT_CHANNEL,
        active=WINDOW,
    )
    assert _run_pair(off, medium=medium).delivery_ratio(6.5, 9.9) == 1.0


def test_a_jammer_with_no_band_still_jams_a_link_with_one():
    # Unchanged behaviour for every scenario that states no band.
    legacy = Jammer("l", mobility=PAST_B, power_dbm=14.0, freq_hz=F0, active=WINDOW)
    assert _run_pair(legacy).delivery_ratio(6.5, 9.9) == 0.0


def test_a_reactive_jammer_does_not_hear_frames_outside_its_band():
    off = ReactiveJammer(
        "r",
        mobility=Static(Vec3(201.0, 0.0, 0.0)),
        power_dbm=30.0,
        freq_hz=NEXT_CHANNEL[0] + 62.5e3,
        band=NEXT_CHANNEL,
        active=WINDOW,
        reaction_s=0.001,
        hold_s=0.010,
    )
    flow = _run_pair(off)
    assert off.triggers == 0
    assert off.energy_j(0.0, 14.0) == 0.0
    assert flow.delivery_ratio(6.5, 9.9) == 1.0


def test_a_reactive_jammer_on_the_channel_still_hears_and_denies():
    on = ReactiveJammer(
        "r",
        mobility=PAST_B,
        power_dbm=14.0,
        freq_hz=F0,
        band=CHANNEL,
        active=WINDOW,
        reaction_s=0.001,
        hold_s=0.050,
    )
    flow = _run_pair(on)
    assert on.triggers > 0
    assert flow.delivery_ratio(6.5, 9.9) == 0.0


def test_a_nodes_reported_interference_counts_only_the_in_band_share():
    nodes = [
        Node("a", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=TRICKLE),
        Node("b", mobility=Static(Vec3(200.0, 0.0, 0.0)), trickle=TRICKLE),
    ]
    sim = Simulation(nodes, shared_lan(["a", "b"], RADIO, band=CHANNEL), seed=0)
    on = Jammer("c", mobility=PAST_B, power_dbm=14.0, freq_hz=F0, band=CHANNEL)
    sim.add_jammer(on)
    sim.run(until_s=1.0)
    on_dbm = sim.interference_dbm("b")
    assert on_dbm is not None

    sim = Simulation(nodes, shared_lan(["a", "b"], RADIO, band=CHANNEL), seed=0)
    sim.add_jammer(dataclasses.replace(on, band=ISM))
    sim.run(until_s=1.0)
    assert sim.interference_dbm("b") == pytest.approx(
        on_dbm + 10.0 * math.log10(125e3 / 26e6)
    )

    sim = Simulation(nodes, shared_lan(["a", "b"], RADIO, band=CHANNEL), seed=0)
    sim.add_jammer(
        dataclasses.replace(on, freq_hz=NEXT_CHANNEL[0] + 1e3, band=NEXT_CHANNEL)
    )
    sim.run(until_s=1.0)
    assert sim.interference_dbm("b") is None
