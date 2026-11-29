"""An attacker need not have unlimited air: a transmitting adversary can keep to
a duty cycle and run on a finite energy budget."""

from __future__ import annotations

import math

import pytest
import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import Channel, FreeSpacePathLoss
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import pair

_RADIO = FreeSpacePathLoss(noise_sigma_db=0.0, max_range_m=1000.0)
_GHOST = wf.PyMac(bytes((2, 0, 0, 0, 0, 0x66)))
_FRAME = forge.link_frame(wf.PyMac.BROADCAST, _GHOST, b"marker" * 20)
_BITRATE = 10_000
_AIRTIME_S = len(_FRAME) * 8 / _BITRATE
_TX_MW = 200.0
_FRAME_MJ = _AIRTIME_S * _TX_MW
_MEDIUM = Medium(FixedRate(bitrate_bps=_BITRATE))


def _at(x: float) -> Static:
    return Static(Vec3(x, 0.0, 2.0))


def _eve(**limits: float) -> Adversary:
    return Adversary("eve", _at(50.0), **limits)


def _pair(medium: Medium | None = _MEDIUM, channel: Channel = _RADIO) -> Simulation:
    """Two members that leave the air empty around the test."""
    nodes = [
        Node("a", mobility=_at(0.0), trickle=(60_000, 60_000)),
        Node("b", mobility=_at(100.0), trickle=(60_000, 60_000)),
    ]
    return Simulation(nodes, [pair("a", "b", channel, medium=medium)], seed=1)


def _heard_at(sim: Simulation, eve: Adversary, frames: int, until_s: float):
    """Queue `frames` at t=30 s; return when each one went on the air."""
    tap = sim.wiretap("a-b")
    for _ in range(frames):
        sim.inject(eve, _FRAME, link="a-b", at_s=30.0)
    sim.run(until_s=until_s)
    return [f.t_s for f in tap.frames if f.raw == _FRAME]


def test_a_duty_cycle_leaves_silence_after_each_frame():
    eve = _eve(duty_cycle=0.25)
    sim = _pair()
    sent = _heard_at(sim, eve, frames=3, until_s=40.0)

    # A quarter duty cycle: each frame starts four airtimes after the last.
    assert sent == pytest.approx(
        [30.0, 30.0 + 4 * _AIRTIME_S, 30.0 + 8 * _AIRTIME_S], abs=1e-3
    )
    assert sim.adversary_stats(eve).duty_wait_s == pytest.approx(
        6 * _AIRTIME_S, abs=1e-3
    )


def test_off_time_is_still_owed_by_a_frame_queued_after_the_radio_idles():
    eve = _eve(duty_cycle=0.25)
    sim = _pair()
    tap = sim.wiretap("a-b")
    sim.inject(eve, _FRAME, link="a-b", at_s=30.0)
    sim.inject(eve, _FRAME, link="a-b", at_s=30.0 + 2 * _AIRTIME_S)
    sim.run(until_s=35.0)

    assert [f.t_s for f in tap.frames if f.raw == _FRAME] == pytest.approx(
        [30.0, 30.0 + 4 * _AIRTIME_S], abs=1e-3
    )


def test_frames_waiting_out_the_duty_cycle_fill_the_queue():
    eve = _eve(duty_cycle=0.01)
    sim = _pair(Medium(FixedRate(bitrate_bps=_BITRATE), queue_limit=2))
    sim.inject(eve, _FRAME, link="a-b", at_s=30.0)
    for _ in range(4):
        sim.inject(eve, _FRAME, link="a-b", at_s=31.0)
    sim.run(until_s=32.0)

    stats = sim.adversary_stats(eve)
    assert (stats.tx_frames, stats.queue_drops) == (1, 2)


def test_it_stops_transmitting_when_its_energy_is_spent():
    eve = _eve(tx_mw=_TX_MW, energy_budget_mj=2.5 * _FRAME_MJ)
    sim = _pair()
    sent = _heard_at(sim, eve, frames=5, until_s=40.0)

    stats = sim.adversary_stats(eve)
    assert len(sent) == 2, "a frame it cannot afford whole is not sent"
    assert (stats.tx_frames, stats.budget_drops) == (2, 3)
    assert stats.tx_airtime_s * _TX_MW <= eve.energy_budget_mj


def test_a_budget_of_exactly_n_frames_sends_n():
    eve = _eve(tx_mw=_TX_MW, energy_budget_mj=3 * _FRAME_MJ)
    sim = _pair()

    assert len(_heard_at(sim, eve, frames=4, until_s=40.0)) == 3


def test_a_zero_budget_sends_nothing():
    eve = _eve(tx_mw=_TX_MW, energy_budget_mj=0.0)
    sim = _pair()

    assert _heard_at(sim, eve, frames=2, until_s=40.0) == []
    assert sim.adversary_stats(eve).budget_drops == 2


def test_one_budget_covers_every_link_it_transmits_on():
    nodes = [
        Node(n, mobility=_at(x), trickle=(60_000, 60_000))
        for n, x in (("a", 0.0), ("b", 100.0), ("c", 200.0))
    ]
    links = [
        pair("a", "b", _RADIO, medium=_MEDIUM),
        pair("b", "c", _RADIO, medium=_MEDIUM),
    ]
    sim = Simulation(nodes, links, seed=1)
    eve = _eve(tx_mw=_TX_MW, energy_budget_mj=1.5 * _FRAME_MJ)
    sim.inject(eve, _FRAME, link="a-b", at_s=30.0)
    sim.inject(eve, _FRAME, link="b-c", at_s=31.0)
    sim.run(until_s=32.0)

    stats = sim.adversary_stats(eve)
    assert (stats.tx_frames, stats.budget_drops) == (1, 1)


@pytest.mark.parametrize(
    "limits",
    [{"duty_cycle": 0.5}, {"tx_mw": _TX_MW, "energy_budget_mj": 10.0}],
)
def test_a_limit_needs_a_link_that_charges_airtime(limits):
    sim = _pair(medium=None)

    with pytest.raises(ValueError, match="medium"):
        sim.inject(_eve(**limits), _FRAME, link="a-b")


def test_a_budget_needs_a_stated_transmit_draw():
    """No default: it would price a louder adversary like a member."""
    with pytest.raises(ValueError, match="tx_mw"):
        _eve(energy_budget_mj=10.0)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("duty_cycle", 0.0),
        ("duty_cycle", 1.1),
        ("duty_cycle", math.nan),
        ("tx_mw", 0.0),
        ("tx_mw", math.inf),
        ("energy_budget_mj", -1.0),
        ("energy_budget_mj", math.nan),
    ],
)
def test_nonsense_limits_are_refused(field, value):
    limits = {"tx_mw": _TX_MW, field: value}

    with pytest.raises(ValueError, match=field):
        _eve(**limits)
