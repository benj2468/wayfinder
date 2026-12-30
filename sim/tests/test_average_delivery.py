"""`average_delivery`: the share of frames a link delivers in the long run,
with what lasts (distance, terrain, shadowing, the horizon) kept and what
does not (multipath, per-frame noise) averaged away. What `wayfinder-ml
generate` labels against (wf-lb7e)."""

from __future__ import annotations

import math
from random import Random
from statistics import fmean

import pytest

pytest.importorskip("simpy")

from wayfinder_sim import NoLinkError
from wayfinder_sim.channel import (
    Channel,
    ChannelSample,
    EarthOccluded,
    FreeSpacePathLoss,
    PerfectWire,
    TerrainMasked,
)
from wayfinder_sim.fading import Faded, Fading
from wayfinder_sim.link import Link
from wayfinder_sim.mobility import EARTH_RADIUS_M, Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.terrain import FlatGround, GaussianPeak, MountainRange

RADIO = FreeSpacePathLoss(noise_sigma_db=1.5)
A, B = Vec3(0.0, 0.0, 2.0), Vec3(500.0, 40.0, 2.0)
FADING = Fading(shadow_sigma_db=6.0, shadow_distance_m=20.0, rician_k_db=0.0)
RIDGE = MountainRange((GaussianPeak(x=250.0, y=20.0, height_m=30.0, sigma_m=60.0),))


def test_a_wire_always_delivers():
    assert PerfectWire().average_delivery(A, B) == 1.0


def _seen(channel: Channel, tx: Vec3, rx: Vec3) -> float:
    """What `evaluate` says 20,000 frames would deliver."""
    rng = Random(1)
    return fmean(
        channel.evaluate(tx, rx, 0.0, rng).delivery_probability for _ in range(20_000)
    )


def test_the_per_frame_noise_counts():
    """The noise decides each frame's fate in `evaluate`, so a good link
    delivers less than its mean signal says (wf-c02w)."""
    noisy = FreeSpacePathLoss(noise_sigma_db=4.0, delivery_steepness=0.6)
    near = Vec3(300.0, 0.0, 2.0)
    at_mean = noisy.delivery_probability(noisy.mean_rssi_dbm(A.distance_to(near)))
    assert noisy.average_delivery(A, near) == pytest.approx(
        _seen(noisy, A, near), abs=0.005
    )
    assert noisy.average_delivery(A, near) < at_mean - 0.03


def test_the_noise_counts_under_a_fade_too():
    """Shadowing only, so that `evaluate` does not move with the time."""
    noisy = FreeSpacePathLoss(noise_sigma_db=4.0, delivery_steepness=0.6)
    faded = Faded(noisy, Fading(shadow_sigma_db=3.0, rician_k_db=None), seed=3)
    near = Vec3(300.0, 0.0, 2.0)
    assert faded.average_delivery(A, near) == pytest.approx(
        _seen(faded, A, near), abs=0.005
    )


def test_a_radio_without_noise_delivers_at_its_mean_signal():
    quiet = FreeSpacePathLoss(noise_sigma_db=0.0)
    mean_dbm = quiet.mean_rssi_dbm(A.distance_to(B))
    assert quiet.average_delivery(A, B) == quiet.delivery_probability(mean_dbm)
    assert quiet.average_delivery(A, B, change_db=-6.0) == quiet.delivery_probability(
        mean_dbm - 6.0
    )


def test_a_radio_delivers_nothing_beyond_its_range():
    short = FreeSpacePathLoss(max_range_m=100.0)
    assert short.average_delivery(A, B) == 0.0


def test_terrain_takes_its_loss_off_the_mean():
    masked = TerrainMasked(RADIO, RIDGE)
    loss = masked.excess_loss_db(A, B)
    assert loss > 3.0, "the ridge must stand in the way for this to test anything"
    assert masked.average_delivery(A, B) == pytest.approx(
        RADIO.average_delivery(A, B, change_db=-loss)
    )


def test_terrain_over_a_faded_radio_keeps_both():
    """`TerrainMasked(Faded(radio))` is the documented order: the ridge's
    loss comes off a link whose shadow and echoes still count."""
    faded = Faded(RADIO, FADING, seed=3)
    masked = TerrainMasked(faded, RIDGE)
    loss = masked.excess_loss_db(A, B)
    assert masked.average_delivery(A, B) == pytest.approx(
        faded.average_delivery(A, B, change_db=-loss)
    )
    assert masked.average_delivery(A, B) < faded.average_delivery(A, B)


def test_clear_ground_changes_nothing():
    """Two masts well above flat ground clear every Fresnel zone."""
    high_a, high_b = Vec3(0.0, 0.0, 60.0), Vec3(500.0, 40.0, 60.0)
    masked = TerrainMasked(RADIO, FlatGround(0.0))
    assert masked.excess_loss_db(high_a, high_b) == 0.0
    assert masked.average_delivery(high_a, high_b) == pytest.approx(
        RADIO.average_delivery(high_a, high_b)
    )


def _sat(altitude_m: float, ground_track_m: float) -> Vec3:
    angle = ground_track_m / EARTH_RADIUS_M
    r = EARTH_RADIUS_M + altitude_m
    return Vec3(r * math.sin(angle), 0.0, r * math.cos(angle) - EARTH_RADIUS_M)


def test_the_planet_blocks_a_satellite_below_the_horizon():
    loud = FreeSpacePathLoss(tx_power_dbm=200.0, rx_gain_dbi=100.0)
    ch = EarthOccluded(loud)
    ground = Vec3(0.0, 0.0, 0.0)
    assert ch.average_delivery(ground, _sat(550_000.0, 6_000_000.0)) == 0.0
    overhead = _sat(550_000.0, 0.0)
    assert ch.average_delivery(ground, overhead) == loud.average_delivery(
        ground, overhead
    )


def _faded_pair() -> Simulation:
    nodes = [Node("a", Static(A)), Node("b", Static(B))]
    link = Link(("a", "b"), Faded(RADIO, FADING, seed=3))
    return Simulation(nodes, [link], seed=0)


def test_a_simulation_answers_for_the_link_between_two_nodes():
    sim = _faded_pair()
    expected = Faded(RADIO, FADING, seed=3).average_delivery(A, B)
    assert sim.average_delivery("a", "b") == pytest.approx(expected)
    assert sim.average_delivery("b", "a") == pytest.approx(expected)


def test_a_faded_link_averages_the_same_while_its_echoes_come_and_go():
    """The bug wf-lb7e was filed for: one `sample_channel` reads the echo of
    an instant. The long-run answer between two radios that stand still must
    not move with it."""
    sim = _faded_pair()
    samples, averages = set(), set()
    for _ in range(20):
        sim.run(until_s=sim.env.now / 1000.0 + 0.5)
        samples.add(round(sim.sample_channel("a", "b").delivery_probability, 6))
        averages.add(sim.average_delivery("a", "b"))
    assert len(samples) > 5, "the echoes must move for this to test anything"
    assert len(averages) == 1


def test_an_unlinked_pair_is_no_link():
    nodes = [Node(n) for n in ("a", "b", "c")]
    sim = Simulation(nodes, [Link(("a", "b"), PerfectWire())], seed=0)
    with pytest.raises(NoLinkError):
        sim.average_delivery("a", "c")


class _OneFrame:
    """A channel that can only answer for one frame."""

    def evaluate(self, tx: Vec3, rx: Vec3, t_s: float, rng: Random) -> ChannelSample:
        return PerfectWire().evaluate(tx, rx, t_s, rng)


def test_a_channel_that_cannot_average_says_so():
    """Falling back to one sample would bring the bug back for any channel
    nobody taught to average."""
    nodes = [Node(n) for n in ("a", "b")]
    sim = Simulation(nodes, [Link(("a", "b"), _OneFrame())], seed=0)
    with pytest.raises(TypeError, match="_OneFrame"):
        sim.average_delivery("a", "b")
