"""An adversary that transmits from where it stands: it needs no node and no
membership of the link, and who receives it is decided by radio physics."""

from __future__ import annotations

import pytest
import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import FreeSpacePathLoss, PerfectWire
from wayfinder_sim.interference import Jammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import pair

# Noise-free with a hard cutoff, so "in range" is a fact rather than a draw.
_RADIO = FreeSpacePathLoss(noise_sigma_db=0.0, max_range_m=1000.0)
_GHOST = wf.PyMac(bytes((2, 0, 0, 0, 0, 0x66)))


def _at(x: float, y: float = 0.0) -> Static:
    return Static(Vec3(x, y, 2.0))


def _eve(x: float, y: float = 0.0, name: str = "eve") -> Adversary:
    return Adversary(name, _at(x, y))


def _pair(
    channel=_RADIO, medium: Medium | None = None, seed: int = 1, quiet: bool = False
) -> Simulation:
    """`a` at 0 m, `b` at 100 m. `quiet` leaves the air empty around t=30 s."""
    extra = {"trickle": (60_000, 60_000)} if quiet else {}
    nodes = [
        Node("a", mobility=_at(0.0), **extra),
        Node("b", mobility=_at(100.0), **extra),
    ]
    return Simulation(nodes, [pair("a", "b", channel, medium=medium)], seed=seed)


def _ghost_ogm(seqno: int = 1) -> bytes:
    # TTL 1: whoever hears it learns the ghost and does not pass it on.
    payload = forge.ogm(orig=_GHOST, seqno=seqno, ttl=1)
    return forge.link_frame(wf.PyMac.BROADCAST, _GHOST, payload)


def _marker() -> bytes:
    return forge.link_frame(wf.PyMac.BROADCAST, _GHOST, b"marker" * 20)


def _shout(sim: Simulation, source: Adversary, frame=_ghost_ogm) -> None:
    """Send often enough that anyone who can hear at all does: delivery near
    the edge of range is a low-odds draw."""
    sim.flood(source, frame, link="a-b", rate_hz=100, start_s=1.0, duration_s=1.0)
    sim.run(until_s=3.0)


def _believers(sim: Simulation) -> list[str]:
    return [
        n
        for n in ("a", "b")
        if _GHOST in [r.originator for r in sim.driver(n).originator_table()]
    ]


@pytest.mark.parametrize(
    ("x", "heard_by"),
    [(50.0, ["a", "b"]), (-950.0, ["a"]), (1050.0, ["b"]), (5000.0, [])],
)
def test_only_receivers_in_range_of_the_adversary_hear_it(x, heard_by):
    sim = _pair()
    _shout(sim, _eve(x))

    assert _believers(sim) == heard_by


def test_flood_accepts_an_adversary():
    sim = _pair()
    tap = sim.wiretap("a-b")
    sim.flood(_eve(50.0), _marker, link="a-b", rate_hz=10, start_s=1.0, duration_s=1.0)
    sim.run(until_s=3.0)

    assert len(tap.containing(b"marker")) == 10
    assert sim.adversary_stats(_eve(50.0)).tx_frames == 10


def test_a_jammer_beside_a_receiver_blocks_the_adversary_there():
    sim = _pair()
    sim.add_jammer(Jammer("j", _at(101.0), power_dbm=20.0))
    _shout(sim, _eve(-10.0))

    assert _believers(sim) == ["a"]


def test_a_cut_link_carries_nothing_from_the_adversary():
    sim = _pair()
    sim.fail_link("a-b", at_s=0.5)
    _shout(sim, _eve(50.0))

    assert _believers(sim) == []


def test_a_positioned_listener_hears_the_adversary_only_within_range():
    sim = _pair()
    near = sim.wiretap("a-b", at=_eve(0.0, 900.0, name="near"))
    far = sim.wiretap("a-b", at=_eve(0.0, -900.0, name="far"))
    _shout(sim, _eve(0.0, 1500.0), _marker)

    assert near.containing(b"marker")
    assert not far.containing(b"marker")


@pytest.mark.parametrize("medium", [None, Medium(FixedRate(bitrate_bps=10_000))])
def test_an_adversary_does_not_hear_itself(medium):
    sim = _pair(medium=medium, quiet=True)
    eve = _eve(50.0)
    tap = sim.wiretap("a-b", at=eve)
    sim.run(until_s=29.0)
    tap.reset()
    sim.inject(eve, _marker(), link="a-b", at_s=30.0)
    sim.run(until_s=31.0)

    assert len(tap) == 0
    assert tap.missed == 0, "nor is it counted as missed"


@pytest.mark.parametrize("medium", [None, Medium(FixedRate(bitrate_bps=100_000))])
def test_an_inaudible_adversary_does_not_change_what_the_mesh_receives(medium):
    """Its frames draw from their own stream."""

    def run(attack: bool) -> list[int | None]:
        lossy = FreeSpacePathLoss(noise_sigma_db=6.0)
        nodes = [Node("a", mobility=_at(0.0)), Node("b", mobility=_at(500.0))]
        sim = Simulation(nodes, [pair("a", "b", lossy, medium=medium)], seed=3)
        if attack:
            sim.flood(
                _eve(1e7),
                _marker,
                link="a-b",
                rate_hz=20,
                start_s=0.0,
                duration_s=10.0,
            )
        sim.record("tq", lambda s: s.tq_to("a", "b"))
        return list(sim.run(until_s=10.0).column("tq"))

    assert run(True) == run(False)


def test_a_lossy_attack_is_reproducible_for_a_seed():
    def landed(seed: int) -> int:
        medium = Medium(FixedRate(bitrate_bps=100_000))
        sim = _pair(FreeSpacePathLoss(), medium=medium, seed=seed, quiet=True)
        sim.run(until_s=29.0)
        before = sim.radio_stats("a")
        sim.flood(
            _eve(0.0, 500.0),
            _marker,
            link="a-b",
            rate_hz=20,
            start_s=30.0,
            duration_s=2.0,
        )
        sim.run(until_s=33.0)
        return (sim.radio_stats("a") - before).rx_frames

    assert 0 < landed(5) < 40
    assert landed(5) == landed(5)


def test_it_collides_with_a_members_frame_where_both_arrive():
    sim = _pair(medium=Medium(FixedRate(bitrate_bps=10_000)), quiet=True)
    sim.run(until_s=29.0)
    before = sim.radio_stats("b")
    # As far from b as a is, so neither captures the other.
    sim.inject(_eve(200.0), _marker(), link="a-b", at_s=30.0)
    sim.inject("a", _marker(), at_s=30.0)
    sim.run(until_s=31.0)
    during = sim.radio_stats("b") - before

    assert during.collisions == 2
    assert during.rx_frames == 0


def test_its_own_frames_queue_rather_than_collide():
    medium = Medium(FixedRate(bitrate_bps=10_000), queue_limit=2)
    sim = _pair(medium=medium, quiet=True)
    eve = _eve(50.0)
    sim.run(until_s=29.0)
    before = sim.radio_stats("a")
    for _ in range(4):
        sim.inject(eve, _marker(), link="a-b", at_s=30.0)
    sim.run(until_s=31.0)

    stats = sim.adversary_stats(eve)
    assert stats.tx_frames == 3, "one on the air and two queued"
    assert stats.queue_drops == 1
    assert stats.tx_airtime_s == pytest.approx(3 * len(_marker()) * 8 / 10_000)
    assert (sim.radio_stats("a") - before).rx_frames == 3


def test_it_ignores_the_regulatory_duty_cycle():
    medium = Medium(FixedRate(bitrate_bps=10_000), duty_cycle=0.01)
    sim = _pair(medium=medium, quiet=True)
    eve = _eve(50.0)
    for _ in range(3):
        sim.inject(eve, _marker(), link="a-b", at_s=30.0)
    sim.run(until_s=31.0)

    assert sim.adversary_stats(eve).tx_frames == 3


def test_it_cannot_listen_while_it_transmits():
    sim = _pair(medium=Medium(FixedRate(bitrate_bps=10_000)), quiet=True)
    eve = _eve(50.0)
    tap = sim.wiretap("a-b", at=eve)
    sim.inject(eve, _marker(), link="a-b", at_s=30.0)
    member = forge.link_frame(wf.PyMac.BROADCAST, sim.mac("a"), b"member" * 20)
    sim.inject("a", member, at_s=30.0)
    sim.inject("a", member, at_s=31.0)
    sim.run(until_s=32.0)

    assert [round(f.t_s) for f in tap.containing(b"member")] == [31]


def test_an_adversary_must_name_the_link_it_transmits_on():
    sim = _pair()
    with pytest.raises(ValueError, match="link"):
        sim.inject(_eve(0.0), _marker())
    with pytest.raises(KeyError):
        sim.inject(_eve(0.0), _marker(), link="nope")


def test_a_wire_cannot_be_transmitted_into_from_a_distance():
    sim = _pair(PerfectWire())
    with pytest.raises(ValueError, match="wire"):
        sim.inject(_eve(0.0), _marker(), link="a-b")


def test_an_adversary_name_cannot_be_reused_for_another():
    sim = _pair()
    sim.wiretap("a-b", at=_eve(0.0))
    with pytest.raises(ValueError, match="eve"):
        sim.inject(_eve(10.0), _marker(), link="a-b")


def test_frames_still_queued_when_the_link_is_cut_are_lost():
    sim = _pair(medium=Medium(FixedRate(bitrate_bps=10_000)), quiet=True)
    eve = _eve(50.0)
    for _ in range(3):
        sim.inject(eve, _marker(), link="a-b", at_s=30.0)
    sim.fail_link("a-b", at_s=30.01)
    sim.run(until_s=31.0)

    stats = sim.adversary_stats(eve)
    assert (stats.tx_frames, stats.outage_losses) == (1, 2)


def test_stats_are_only_for_an_adversary_the_simulation_knows():
    with pytest.raises(KeyError):
        _pair().adversary_stats(_eve(0.0))
