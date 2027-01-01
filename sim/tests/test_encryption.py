"""Hop-by-hop encryption's airtime on a LoRa channel (design 70 §3.3, §4)."""

from __future__ import annotations

import itertools

import pytest
import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.medium import LoRaPhy, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh

_RADIO = FreeSpacePathLoss(noise_sigma_db=0.0, max_range_m=1000.0)
_SEALED = 0x88B6
_NAMES = ("a", "b", "c", "d")


def _at(x: float, y: float = 0.0) -> Static:
    return Static(Vec3(x, y, 2.0))


def _lora(*, encrypted: bool) -> Simulation:
    """Four members sharing one SF7, 125 kHz channel."""
    nodes = [
        Node(name, mobility=_at(100.0 * i), credential=Credential())
        for i, name in enumerate(_NAMES)
    ]
    link = Link(
        _NAMES,
        _RADIO,
        name="air",
        medium=Medium(LoRaPhy(), duty_cycle=1.0),
        trickle=(4_000, 64_000),
        tx_delay_s=0.5,
    )
    sim = Simulation(
        nodes, [link], seed=3, mesh=Mesh(root_seed=bytes([7]) * 32), timing="arrival"
    )
    if encrypted:
        for i, name in enumerate(_NAMES):
            sim.driver(name).enable_encryption(bytes([i + 1]) * 32)
    return sim


def _airtime(sim: Simulation, names=_NAMES) -> float:
    return sum(sim.radio_stats(name).tx_airtime_s for name in names)


def _received(sim: Simulation, name: str) -> list[bytes]:
    return list(iter(lambda: sim.poll_local(name), None))


def test_a_silent_mesh_sends_nothing_sealed():
    def run(encrypted: bool) -> tuple[float, int, int]:
        sim = _lora(encrypted=encrypted)
        heard: list[bytes] = []
        sim.wiretap(
            "air",
            at=Adversary("spy", _at(150.0, 10.0)),
            on_hear=lambda frame: heard.append(frame.raw[12:14]),
        )
        sim.run(until_s=900.0)
        return _airtime(sim), len(heard), heard.count(_SEALED.to_bytes(2, "big"))

    plain_s, _, _ = run(False)
    sealed_s, heard, sealed = run(True)
    print(f"silent airtime {plain_s:.1f} s plain, {sealed_s:.1f} s with encryption")
    assert heard > 100
    assert sealed == 0
    assert sealed_s == plain_s


def test_a_crowded_channel_once_keyed_costs_about_the_overhead():
    def run(encrypted: bool) -> tuple[float, int]:
        sim = _lora(encrypted=encrypted)
        # One 60-byte broadcast every 5 s, the members taking turns, long
        # enough for the keys (see the known bug below).
        for i, name in zip(range(360), itertools.cycle(_NAMES)):
            sim.send(name, "*", i.to_bytes(2, "big") * 30, at_s=200.0 + 5.0 * i)
        sim.run(until_s=2100.0)
        # The last third, once every key is held.
        late = sum(
            int.from_bytes(frame[-2:], "big") >= 240
            for n in _NAMES
            for frame in _received(sim, n)
        )
        return _airtime(sim), late

    plain_s, plain_late = run(False)
    sealed_s, sealed_late = run(True)
    print(
        f"airtime {plain_s:.1f} s plain, {sealed_s:.1f} s sealed; "
        f"late deliveries {plain_late} plain, {sealed_late} sealed"
    )
    assert sealed_late >= 0.75 * plain_late
    assert sealed_s < 1.4 * plain_s


def test_forged_frames_cost_no_more_airtime_than_the_budget_allows():
    attack_s = 600.0

    def run(attacked: bool) -> float:
        sim = _lora(encrypted=True)
        if attacked:
            ids = itertools.count()
            victim = sim.mac("a")

            def forged() -> bytes:
                body = bytes([0x20]) + next(ids).to_bytes(4, "big") + bytes(40)
                return forge.link_frame(
                    wf.PyMac.BROADCAST, victim, body, protocol=_SEALED
                )

            sim.flood(
                Adversary("eve", _at(150.0, 50.0)),
                forged,
                rate_hz=0.5,
                start_s=100.0,
                duration_s=attack_s,
                link="air",
            )
        sim.run(until_s=100.0 + attack_s)
        return _airtime(sim)

    quiet_s = run(False)
    attacked_s = run(True)
    print(f"airtime {quiet_s:.2f} s quiet, {attacked_s:.2f} s attacked")
    # §3.3: 0.8 s for each neighbour a node has, once, then 0.3% per node.
    allowed = len(_NAMES) * (0.8 * (len(_NAMES) - 1) + 0.003 * attack_s)
    assert attacked_s - quiet_s <= allowed


@pytest.mark.known_bug("wf-1q5e", raises=AssertionError)
def test_every_member_reads_a_newly_heard_neighbour_on_a_crowded_channel():
    sim = _lora(encrypted=True)
    for i in range(40):
        sim.send("d", "*", b"honest %d" % i, at_s=200.0 + 30.0 * i)
    sim.run(until_s=1500.0)
    got = {name: len(_received(sim, name)) for name in "abc"}
    assert min(got.values()) >= 20, got
