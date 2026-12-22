"""Per-radio tuning on a shared link: each member of a link can sit on its
own channel (`Simulation.tune`).

`Link.band` and `Hopping` keep every member on one channel by construction.
A mesh that changes channel to get away from a jammer does not move in one
instant, so here radios on different channels do not hear each other, a radio
that retunes loses the frame it was receiving, and a jammer counts against
the channel the receiver is on.
"""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.forge import link_frame
from wayfinder_sim.interference import Jammer, ReactiveJammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import shared_lan

RED = (902.0e6, 903.0e6)
BLUE = (905.0e6, 906.0e6)
RADIO = FreeSpacePathLoss(
    freq_hz=904.0e6, tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
)
PROTOCOL = 0x88B5


#: The shared air most of these tests put their radios on.
_MEDIUM = Medium(phy=FixedRate(50_000))


def _sim(names=("a", "b", "c"), *, medium: Medium | None = _MEDIUM):
    """Radios 100 m apart in a line, all on RED."""
    (link,) = shared_lan(list(names), RADIO)
    link.medium = medium
    link.band = RED
    link.name = "air"
    nodes = [
        Node(n, mobility=Static(Vec3(100.0 * i, 0.0, 2.0))) for i, n in enumerate(names)
    ]
    return Simulation(nodes, [link], seed=1)


def _hears(sim: Simulation, node: str) -> list[bytes]:
    """Every frame of `PROTOCOL` that reaches `node`, as it arrives."""
    got: list[bytes] = []

    def on_frame(link: str, frame: bytes) -> bool:
        if int.from_bytes(frame[12:14], "big") != PROTOCOL:
            return False
        got.append(frame)
        return True

    sim.on_frame(node, on_frame)
    return got


def _send(sim: Simulation, src: str, at_s: float, body: bytes = b"x" * 100) -> None:
    frame = link_frame(
        type(sim.mac(src)).BROADCAST, sim.mac(src), body, protocol=PROTOCOL
    )
    sim.inject(src, frame, at_s=at_s)


def test_radios_on_different_channels_do_not_hear_each_other():
    sim = _sim()
    b, c = _hears(sim, "b"), _hears(sim, "c")
    sim.tune("a", "air", BLUE)
    sim.tune("c", "air", BLUE)
    _send(sim, "a", 1.0)
    sim.run(until_s=2.0)
    assert (len(b), len(c)) == (0, 1)
    assert sim.band_of("a", "air") == BLUE
    assert sim.band_of("b", "air") == RED


def test_frames_on_another_channel_do_not_collide():
    sim = _sim(("a", "b", "c", "d"))
    b = _hears(sim, "b")
    sim.tune("c", "air", BLUE)
    _send(sim, "a", 1.0)
    _send(sim, "c", 1.0)
    sim.run(until_s=2.0)
    assert len(b) == 1


def test_retuning_mid_frame_loses_the_frame():
    # 114 bytes at 50 kbit/s is 18 ms on the air.
    sim = _sim()
    b, c = _hears(sim, "b"), _hears(sim, "c")
    _send(sim, "a", 1.0)
    sim.run(until_s=1.005)
    sim.tune("b", "air", BLUE)
    sim.tune("b", "air", RED)  # back before it ends: the frame is still lost
    sim.run(until_s=2.0)
    assert (len(b), len(c)) == (0, 1)


def test_a_retuning_radio_is_deaf_and_mute_until_it_settles():
    sim = _sim()
    b, a = _hears(sim, "b"), _hears(sim, "a")
    sim.run(until_s=1.0)
    sim.tune("b", "air", RED, settle_s=0.5)
    _send(sim, "a", 1.2)  # b is still settling
    _send(sim, "b", 1.3)  # held until b has settled
    sim.run(until_s=1.45)
    assert (len(a), len(b)) == (0, 0)
    sim.run(until_s=2.0)
    assert (len(a), len(b)) == (1, 0)


def test_a_jammer_counts_against_the_channel_the_receiver_is_on():
    sim = _sim()
    b, c = _hears(sim, "b"), _hears(sim, "c")
    sim.add_jammer(
        Jammer(
            "red",
            mobility=Static(Vec3(100.0, 50.0, 2.0)),
            power_dbm=30.0,
            freq_hz=902.5e6,
            band=RED,
        )
    )
    _send(sim, "a", 1.0)
    sim.run(until_s=1.5)
    assert (len(b), len(c)) == (0, 0)
    assert sim.interference_dbm("b") is not None
    for n in ("a", "b", "c"):
        sim.tune(n, "air", BLUE)
    assert sim.interference_dbm("b") is None
    _send(sim, "a", 2.0)
    sim.run(until_s=3.0)
    assert (len(b), len(c)) == (1, 1)


def test_a_reactive_jammer_hears_the_channel_the_sender_is_on():
    sim = _sim()
    jammer = ReactiveJammer(
        "red",
        mobility=Static(Vec3(100.0, 50.0, 2.0)),
        power_dbm=30.0,
        freq_hz=902.5e6,
        band=RED,
    )
    for n in ("a", "b", "c"):
        sim.tune(n, "air", BLUE)
    sim.add_jammer(jammer)
    _send(sim, "a", 1.0)
    sim.run(until_s=2.0)
    assert jammer.triggers == 0


def test_a_consumed_frame_never_reaches_the_router():
    sim = _sim()
    seen: list[int] = []

    def on_frame(link: str, frame: bytes) -> bool:
        seen.append(len(frame))
        return True

    sim.on_frame("b", on_frame)
    sim.run(until_s=10.0)
    assert seen
    assert not sim.has_route("b", "a")
    assert sim.has_route("c", "a")


def test_tuning_needs_a_medium_and_a_real_member():
    with pytest.raises(ValueError, match="medium"):
        _sim(medium=None).tune("a", "air", BLUE)
    with pytest.raises(ValueError, match="not on link"):
        _sim().tune("z", "air", BLUE)
    with pytest.raises(ValueError, match="settle_s"):
        _sim().tune("a", "air", BLUE, settle_s=-1.0)
