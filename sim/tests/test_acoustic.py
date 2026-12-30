"""The underwater acoustic channel, and frames that take real time to arrive on
a contended medium."""

from __future__ import annotations

import dataclasses
from random import Random
from statistics import fmean

import pytest

pytest.importorskip("simpy")

import wayfinder_py as wf
from wayfinder_sim.acoustic import AcousticChannel, absorption_db_per_km
from wayfinder_sim.channel import Averaging, FreeSpacePathLoss, PerfectWire
from wayfinder_sim.link import Link
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

QUIET_ROUTER = (600_000, 600_000)
"""A Trickle schedule with no advert inside these tests' few seconds."""
CLEAN = AcousticChannel(noise_sigma_db=0.0)


def _broadcast(n: int = 111) -> bytes:
    """A frame routers drop as malformed: 125 bytes, 1 s at 1 kb/s."""
    return bytes(wf.PyMac.BROADCAST.bytes) + bytes(6) + b"\xff\xff" + bytes(n)


def _line(xs: dict[str, float], channel, **medium) -> Simulation:
    """Radios on a line on one 1 kb/s segment, no adverts in the way."""
    names = tuple(xs)
    return Simulation(
        [
            Node(n, mobility=Static(Vec3(x, 0.0, -50.0)), trickle=QUIET_ROUTER)
            for n, x in xs.items()
        ],
        [
            Link(
                names,
                channel,
                name="sea",
                medium=Medium(FixedRate(1000.0), **medium),
                tx_delay_s=0.0,
            )
        ],
        timing="arrival",
    )


def _heard(sim: Simulation, node: str) -> list[float]:
    """The times (s) at which test frames reach `node`'s router."""
    times: list[float] = []

    def hook(_link: str, frame: bytes) -> bool:
        if frame[12:14] == b"\xff\xff":
            times.append(sim.env.now / 1000.0)
        return False

    sim.on_frame(node, hook)
    return times


# --- the channel -------------------------------------------------------------


@pytest.mark.parametrize(("khz", "db_per_km"), [(1.0, 0.069), (10.0, 1.187)])
def test_absorption_follows_thorps_formula(khz, db_per_km):
    # Worked by hand from Stojanovic 2007, equation 3.
    assert absorption_db_per_km(khz) == pytest.approx(db_per_km, abs=0.001)


def test_sound_takes_two_thirds_of_a_second_per_kilometre():
    sample = CLEAN.evaluate(Vec3(0, 0, -10), Vec3(1500, 0, -10), 0.0, Random(0))
    assert sample.latency_ms == pytest.approx(1000.0)


def test_the_default_modem_works_to_about_its_rated_range():
    def delivery(m: float) -> float:
        return CLEAN.average_delivery(Vec3(0, 0, -10), Vec3(m, 0, -10))

    assert delivery(2000.0) > 0.99
    assert delivery(3500.0) == pytest.approx(0.5, abs=0.1)
    assert delivery(5000.0) < 0.01


def test_a_higher_pitch_does_not_carry_as_far():
    low = AcousticChannel(freq_khz=10.0)
    assert low.mean_snr_db(3000.0) > CLEAN.mean_snr_db(3000.0)


def test_noise_varies_a_frames_snr_and_lowers_a_good_links_average():
    noisy = dataclasses.replace(CLEAN, noise_sigma_db=3.0)
    a, b = Vec3(0, 0, -10), Vec3(3000, 0, -10)
    rng = Random(1)
    assert len({noisy.evaluate(a, b, 0.0, rng).metrics.quality for _ in range(20)}) > 1
    seen = fmean(
        noisy.evaluate(a, b, 0.0, rng).delivery_probability for _ in range(20_000)
    )
    assert noisy.average_delivery(a, b) == pytest.approx(seen, abs=0.01)
    assert noisy.average_delivery(a, b) < CLEAN.average_delivery(a, b) - 0.02
    assert isinstance(noisy, Averaging)


# --- arrival times on a contended medium -------------------------------------


def test_a_frame_arrives_after_its_airtime_and_its_travel():
    sim = _line({"a": 0.0, "b": 1500.0}, CLEAN)
    times = _heard(sim, "b")
    sim.inject("a", _broadcast(), at_s=1.0, link="sea")
    sim.run(until_s=5.0)
    assert times == [pytest.approx(3.0)]


def test_frames_sent_apart_collide_where_they_arrive_together():
    # b is 1 s from a and 2 s from c, so c sending 1 s earlier lands on a's.
    sim = _line({"a": 0.0, "b": 1500.0, "c": 4500.0}, PerfectWireAtSea())
    times = _heard(sim, "b")
    sim.inject("c", _broadcast(), at_s=1.0, link="sea")
    sim.inject("a", _broadcast(), at_s=2.0, link="sea")
    sim.run(until_s=8.0)
    assert times == []
    assert sim.radio_stats("b").collisions == 2


def test_frames_sent_together_do_not_collide_where_they_arrive_apart():
    sim = _line({"a": 0.0, "b": 1500.0, "c": 4500.0}, PerfectWireAtSea())
    times = _heard(sim, "b")
    sim.inject("a", _broadcast(), at_s=1.0, link="sea")
    sim.inject("c", _broadcast(), at_s=1.0, link="sea")
    sim.run(until_s=8.0)
    assert times == [pytest.approx(3.0), pytest.approx(4.0)]


def test_two_nodes_sending_at_once_still_hear_each_other():
    # Each has finished talking by the time the other's sound arrives.
    sim = _line({"a": 0.0, "b": 3000.0}, PerfectWireAtSea())
    at_a, at_b = _heard(sim, "a"), _heard(sim, "b")
    sim.inject("a", _broadcast(), at_s=1.0, link="sea")
    sim.inject("b", _broadcast(), at_s=1.0, link="sea")
    sim.run(until_s=8.0)
    assert at_a == at_b == [pytest.approx(4.0)]


def test_sound_already_sent_outlives_its_sender():
    sim = _line({"a": 0.0, "b": 3000.0}, CLEAN)
    times = _heard(sim, "b")
    sim.inject("a", _broadcast(), at_s=1.0, link="sea")
    sim.fail_node("a", at_s=2.5)  # sent by 2.0, still travelling
    sim.run(until_s=8.0)
    assert times == [pytest.approx(4.0)]


def test_a_sender_cut_off_mid_frame_is_not_heard():
    sim = _line({"a": 0.0, "b": 3000.0}, CLEAN)
    times = _heard(sim, "b")
    sim.inject("a", _broadcast(), at_s=1.0, link="sea")
    sim.fail_node("a", at_s=1.5)
    sim.run(until_s=8.0)
    assert times == []


def test_a_link_with_no_travel_time_is_judged_as_it_was():
    channel = FreeSpacePathLoss(noise_sigma_db=0.0)
    sim = _line({"a": 0.0, "b": 100.0, "c": 200.0}, channel)
    times = _heard(sim, "b")
    sim.inject("a", _broadcast(), at_s=1.0, link="sea")
    sim.inject("c", _broadcast(), at_s=1.5, link="sea")
    sim.run(until_s=5.0)
    assert times == []
    assert sim.radio_stats("b").collisions == 2


@dataclasses.dataclass(frozen=True)
class PerfectWireAtSea:
    """Every frame arrives at the same strength, at the speed of sound: only
    timing decides."""

    def evaluate(self, tx, rx, t_s, rng):
        sample = PerfectWire().evaluate(tx, rx, t_s, rng)
        return dataclasses.replace(sample, latency_ms=tx.distance_to(rx) / 1.5)
