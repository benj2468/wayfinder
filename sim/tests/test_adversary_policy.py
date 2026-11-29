"""An adversary's policy hook: code run on each frame it hears
(`wiretap(on_hear=...)`) and on a timer of its own (`Simulation.every`)."""

from __future__ import annotations

import math

import pytest
import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.adversary import Adversary, CapturedFrame
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Jammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import pair

# Noise-free with a hard cutoff, so "in range" is a fact rather than a draw.
_RADIO = FreeSpacePathLoss(noise_sigma_db=0.0, max_range_m=1000.0)
_GHOST = wf.PyMac(bytes((2, 0, 0, 0, 0, 0x66)))
_A = wf.PyMac(bytes((2, 0, 0, 0, 0, 0x0A)))


def _at(x: float, y: float = 0.0) -> Static:
    return Static(Vec3(x, y, 2.0))


def _eve(x: float = 50.0, y: float = 0.0, name: str = "eve") -> Adversary:
    return Adversary(name, _at(x, y))


def _pair(channel=_RADIO, medium: Medium | None = None) -> Simulation:
    """`a` at 0 m, `b` at 100 m, quiet around t=30 s."""
    nodes = [
        Node("a", mac=_A, mobility=_at(0.0), trickle=(60_000, 60_000)),
        Node("b", mobility=_at(100.0), trickle=(60_000, 60_000)),
    ]
    return Simulation(nodes, [pair("a", "b", channel, medium=medium)], seed=1)


def _marker() -> bytes:
    return forge.link_frame(wf.PyMac.BROADCAST, _GHOST, b"marker" * 20)


def _hearing(sim: Simulation, at: Adversary) -> list[tuple[float, CapturedFrame]]:
    """Tap `a-b` from `at`, noting when its policy is handed each marker."""
    heard: list[tuple[float, CapturedFrame]] = []

    def note(frame: CapturedFrame) -> None:
        if frame.raw == _marker():
            heard.append((sim.env.now / 1000.0, frame))

    sim.wiretap("a-b", at=at, on_hear=note)
    return heard


def test_the_policy_is_handed_each_frame_the_adversary_hears():
    sim = _pair()
    near = _hearing(sim, _eve())
    far = _hearing(sim, _eve(0.0, 5000.0, name="far"))
    for at_s in (30.0, 31.0):
        sim.inject("a", _marker(), at_s=at_s)
    sim.run(until_s=32.0)
    assert [t for t, _ in near] == pytest.approx([30.0, 31.0])
    assert [frame.src for _, frame in near] == [_GHOST, _GHOST]
    assert far == []


def test_a_policy_needs_a_listener_with_a_position():
    with pytest.raises(ValueError, match="at="):
        _pair().wiretap("a-b", on_hear=lambda frame: None)


def test_the_policy_runs_once_the_channels_latency_has_passed():
    sim = _pair(FreeSpacePathLoss(noise_sigma_db=0.0, latency_ms=250.0))
    heard = _hearing(sim, _eve())
    sim.inject("a", _marker(), at_s=30.0)
    sim.run(until_s=31.0)
    assert [t for t, _ in heard] == pytest.approx([30.25])


def test_on_a_contended_link_the_policy_runs_when_the_frame_has_ended():
    medium = Medium(FixedRate(bitrate_bps=1000.0))
    sim = _pair(medium=medium)
    heard = _hearing(sim, _eve())
    sim.inject("a", _marker(), at_s=30.0)
    sim.run(until_s=40.0)
    airtime_s = medium.phy.airtime_s(len(_marker()))
    assert airtime_s > 0.5
    assert [t for t, _ in heard] == pytest.approx([30.0 + airtime_s])
    # The record still says when the frame started.
    assert heard[0][1].t_s == pytest.approx(30.0)


def test_a_frame_the_adversary_fails_to_receive_never_reaches_the_policy():
    sim = _pair()
    sim.add_jammer(Jammer("j", _at(50.0, 801.0), power_dbm=30.0))
    heard = _hearing(sim, _eve(50.0, 800.0))
    sim.inject("a", _marker(), at_s=30.0)
    sim.run(until_s=31.0)
    assert heard == []


@pytest.mark.parametrize("eve_y, believed", [(0.0, True), (5000.0, False)])
def test_a_policy_can_answer_what_it_hears(eve_y: float, believed: bool):
    sim = _pair()
    eve = _eve(50.0, eve_y)
    payload = forge.ogm(orig=_GHOST, seqno=1, ttl=1)
    # Sent in `a`'s name: an open node routes only through a neighbour that has
    # echoed its OGMs (design 30), which an invented sender never has.
    forged = forge.link_frame(wf.PyMac.BROADCAST, _A, payload)

    def answer(frame: CapturedFrame) -> None:
        if frame.raw == _marker():
            sim.inject(eve, forged, link="a-b")

    sim.wiretap("a-b", at=eve, on_hear=answer)
    # After the first OGM round (60 s), so `b` has heard `a` echo it.
    sim.inject("a", _marker(), at_s=90.0)
    sim.run(until_s=91.0)
    assert sim.has_route("b", _A)
    assert sim.has_route("b", _GHOST) is believed
    assert sim.adversary_stats(eve).tx_frames == (1 if believed else 0)


def test_every_runs_an_action_on_a_period():
    sim = _pair()
    ran: list[float] = []
    sim.every(2.0, lambda: ran.append(sim.env.now / 1000.0), start_s=1.0)
    sim.run(until_s=8.0)
    assert ran == pytest.approx([1.0, 3.0, 5.0, 7.0])


def test_every_started_late_begins_at_once():
    sim = _pair()
    sim.run(until_s=10.0)
    ran: list[float] = []
    sim.every(4.0, lambda: ran.append(sim.env.now / 1000.0))
    sim.run(until_s=19.0)
    assert ran == pytest.approx([10.0, 14.0, 18.0])


@pytest.mark.parametrize("period_s", [0.0, -1.0, math.inf, math.nan])
def test_every_refuses_a_period_that_is_not_positive_and_finite(period_s: float):
    with pytest.raises(ValueError, match="period_s"):
        _pair().every(period_s, lambda: None)
