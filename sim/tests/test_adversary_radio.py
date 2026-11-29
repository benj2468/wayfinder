"""An adversary's radio need not be a member's: it can transmit louder than one
and carry a better antenna."""

from __future__ import annotations

import math
from random import Random

import pytest
import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import (
    Channel,
    EarthOccluded,
    FreeSpacePathLoss,
    PerfectWire,
    TerrainMasked,
    with_gain,
)
from wayfinder_sim.interference import Jammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.terrain import FlatGround
from wayfinder_sim.topology import pair

# Noise-free with a hard cutoff, so "in range" is a fact rather than a draw.
_RADIO = FreeSpacePathLoss(noise_sigma_db=0.0, max_range_m=1000.0)
_GHOST = wf.PyMac(bytes((2, 0, 0, 0, 0, 0x66)))
_CONTENDED = [None, Medium(FixedRate(1_000_000))]


def _at(x: float) -> Static:
    return Static(Vec3(x, 0.0, 2.0))


def _eve(x: float, name: str = "eve", **radio: float) -> Adversary:
    return Adversary(name, _at(x), **radio)


def _pair(channel: Channel = _RADIO, medium: Medium | None = None) -> Simulation:
    """`a` at 0 m, `b` at 100 m, with the air empty around the test."""
    nodes = [
        Node("a", mobility=_at(0.0), trickle=(60_000, 60_000)),
        Node("b", mobility=_at(100.0), trickle=(60_000, 60_000)),
    ]
    return Simulation(nodes, [pair("a", "b", channel, medium=medium)], seed=1)


def _ghost_ogm() -> bytes:
    # TTL 1: whoever hears it learns the ghost and does not pass it on.
    payload = forge.ogm(orig=_GHOST, seqno=1, ttl=1)
    return forge.link_frame(wf.PyMac.BROADCAST, _GHOST, payload)


def _marker() -> bytes:
    return forge.link_frame(wf.PyMac.BROADCAST, _GHOST, b"marker" * 20)


def _flood(sim: Simulation, source, frame=_ghost_ogm) -> None:
    sim.flood(source, frame, link="a-b", rate_hz=100, start_s=1.0, duration_s=1.0)


def _believers(sim: Simulation) -> list[str]:
    return [
        n
        for n in ("a", "b")
        if _GHOST in [r.originator for r in sim.driver(n).originator_table()]
    ]


@pytest.mark.parametrize("medium", _CONTENDED)
@pytest.mark.parametrize(
    ("radio", "heard_by"),
    [
        ({}, []),
        ({"extra_tx_power_db": 20.0}, ["a", "b"]),
        ({"antenna_gain_db": 20.0}, ["a", "b"]),
    ],
)
def test_a_stronger_transmitter_reaches_members_from_farther(radio, heard_by, medium):
    sim = _pair(medium=medium)
    _flood(sim, _eve(-1500.0, **radio))
    sim.run(until_s=3.0)

    assert _believers(sim) == heard_by


@pytest.mark.parametrize("medium", _CONTENDED)
@pytest.mark.parametrize(
    ("radio", "hears"),
    [
        ({}, False),
        # Transmit power does nothing for a receiver.
        ({"extra_tx_power_db": 20.0}, False),
        ({"antenna_gain_db": 20.0}, True),
    ],
)
def test_only_antenna_gain_extends_how_far_a_tap_hears(radio, hears, medium):
    sim = _pair(medium=medium)
    tap = sim.wiretap("a-b", at=_eve(-1500.0, **radio))
    _flood(sim, "a", _marker)
    sim.run(until_s=3.0)

    assert bool(tap.containing(b"marker")) is hears
    assert tap.missed > 0 or hears


@pytest.mark.parametrize("medium", _CONTENDED)
def test_a_listener_gain_adds_to_a_transmitters(medium):
    # 6 km apart on a 1 km radio: neither 8 dB alone closes it, 16 dB does.
    heard = {}
    for gain in (0.0, 8.0):
        sim = _pair(medium=medium)
        tap = sim.wiretap("a-b", at=_eve(-3000.0, "ear", antenna_gain_db=gain))
        _flood(sim, _eve(3000.0, "mal", extra_tx_power_db=8.0), _marker)
        sim.run(until_s=3.0)
        heard[gain] = bool(tap.containing(b"marker"))

    assert heard == {0.0: False, 8.0: True}


@pytest.mark.parametrize("medium", _CONTENDED)
def test_antenna_gain_amplifies_a_jammer_as_much_as_the_signal(medium):
    sim = _pair(medium=medium)
    sim.add_jammer(Jammer("j", _at(500.0), power_dbm=-30.0))
    tap = sim.wiretap("a-b", at=_eve(500.0, antenna_gain_db=30.0))
    _flood(sim, "a", _marker)
    sim.run(until_s=3.0)

    assert not tap.containing(b"marker")


@pytest.mark.parametrize("medium", _CONTENDED)
def test_extra_power_gets_through_a_jammer(medium):
    heard = {}
    for boost in (0.0, 40.0):
        sim = _pair(medium=medium)
        # 10 m beyond `a`, loud enough to drown a member's signal from -500 m.
        sim.add_jammer(Jammer("j", _at(-10.0), power_dbm=-20.0))
        _flood(sim, _eve(-500.0, extra_tx_power_db=boost))
        sim.run(until_s=3.0)
        heard[boost] = "a" in _believers(sim)

    assert heard == {0.0: False, 40.0: True}


@pytest.mark.parametrize("medium", _CONTENDED)
def test_a_senders_power_gets_through_to_a_jammed_tap(medium):
    sim = _pair(medium=medium)
    # At the tap the jammer is 10 dB over an unboosted sender 500 m away.
    sim.add_jammer(Jammer("j", _at(500.0), power_dbm=-30.0))
    tap = sim.wiretap("a-b", at=_eve(500.0, "ear"))
    _flood(sim, _eve(1000.0, "mal", extra_tx_power_db=40.0), _marker)
    sim.run(until_s=3.0)

    assert tap.containing(b"marker")


def _sample(channel, distance_m: float):
    return channel.evaluate(
        Vec3(0.0, 0.0, 50.0), Vec3(distance_m, 0.0, 50.0), 0.0, Random(0)
    )


@pytest.mark.parametrize(
    "channel",
    [_RADIO, TerrainMasked(_RADIO, FlatGround()), EarthOccluded(_RADIO)],
    ids=["free-space", "terrain", "earth"],
)
def test_gain_adds_to_the_signal_and_stretches_the_range_cutoff(channel):
    boosted = with_gain(channel, 20.0)

    rssi = _sample(channel, 200.0).metrics.rssi_dbm
    assert _sample(boosted, 200.0).metrics.rssi_dbm == rssi + 20
    # 20 dB is ten times the free-space range, and no more.
    limit = 10_000.0  # ten times `_RADIO.max_range_m`
    assert _sample(boosted, limit - 1.0).delivery_probability > 0.0
    assert _sample(boosted, limit + 1.0).delivery_probability == 0.0


def test_no_gain_leaves_the_channel_alone():
    wire = PerfectWire()

    assert with_gain(wire, 0.0) is wire


def test_gain_on_a_channel_without_a_signal_level_is_refused():
    with pytest.raises(ValueError, match="PerfectWire"):
        with_gain(PerfectWire(), 3.0)


class _Opaque:
    """A radio model `with_gain` knows nothing about."""

    def evaluate(self, tx, rx, t_s, rng):
        return _RADIO.evaluate(tx, rx, t_s, rng)


@pytest.mark.parametrize("use", ["tap", "inject"])
def test_a_gain_the_link_cannot_take_is_refused_up_front(use):
    sim = _pair(channel=_Opaque())
    eve = _eve(0.0, antenna_gain_db=3.0)

    with pytest.raises(ValueError, match="_Opaque"):
        if use == "tap":
            sim.wiretap("a-b", at=eve)
        else:
            sim.inject(eve, _marker(), link="a-b")
    # Refused before it took the name.
    sim.wiretap("a-b", at=_eve(0.0))


@pytest.mark.parametrize("field", ["extra_tx_power_db", "antenna_gain_db"])
@pytest.mark.parametrize("value", [math.nan, math.inf])
def test_a_radio_figure_must_be_finite(field, value):
    with pytest.raises(ValueError, match=field):
        _eve(0.0, **{field: value})
