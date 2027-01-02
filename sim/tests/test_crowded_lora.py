"""Pins what `sim/scenarios/crowded_lora.py` claims: a LoRa channel carries a
handful of sensors at 5-minute adverts and collapses past the collision
ceiling, contention short of collapse leaves the advert load at steady state, and the
closed-form ceilings are upper bounds on what the simulation delivers.

It also pins that arrival timing at LoRa's transmit delay of 0 no longer costs
delivery (design 61), which is why the published sweep runs on it (wf-t1ck)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from crowded_lora import (
    LORA_TX_DELAY_S,
    TARGET_DELIVERY,
    ChannelRun,
    build_simulation,
    capacity,
    collision_limited_n,
    duty_limited_n,
    median_run,
    run_point,
    showcase,
)


def test_a_few_sensors_deliver_and_a_crowd_does_not():
    few = median_run(4, 300.0)
    busy = median_run(8, 300.0)
    crowd = median_run(20, 300.0)
    assert few.delivery >= TARGET_DELIVERY
    assert crowd.delivery < 0.75
    assert crowd.busiest_duty <= 0.0101  # the regulator holds
    # Contended but not yet collapsed: readings are lost, but a purge that only
    # prunes spare paths resets nothing, so the adverts stay on schedule
    # (design 33; they ran about 1.4x when any pruned path reset Trickle).
    assert busy.amplification < 1.15


def test_collisions_bind_before_the_duty_cycle_and_scale_as_a_square_root():
    for i in (60.0, 300.0, 900.0):
        assert collision_limited_n(i) < duty_limited_n(i)
    assert collision_limited_n(1200.0) == pytest.approx(2 * collision_limited_n(300.0))


HELD_SEEDS = range(10)


def test_the_published_sweep_is_on_arrival_timing_at_loras_delay():
    sim, _, _ = build_simulation(2, 900.0, seed=0)
    assert sim.timing == "arrival"
    # Both LoRa drivers send at once (design 50 §3.2), so the scenario's
    # links carry LoRa's delay of 0.
    assert LORA_TX_DELAY_S == 0.0
    assert all(link.tx_delay_s == LORA_TX_DELAY_S for link in sim.links)


def test_arrival_timing_delivers_what_tick_timing_does():
    """wf-qbii, fixed by design 61. Every neighbour of a sender receives its
    advert at the same instant. While each answered at once, the answers
    collided at the sender, it never learned that anyone heard it, and on some
    fields a sensor never routed at all: 4 sensors at 30-minute adverts had a
    median of 0.29, and seeds of 2 sensors had 0."""
    two = [run_point(2, 1800.0, seed=s, timing="arrival").delivery for s in HELD_SEEDS]
    assert min(two) >= TARGET_DELIVERY
    for sensors in (4, 6):
        assert median_run(sensors, 1800.0, timing="arrival").delivery >= TARGET_DELIVERY


def _point(sensors: int, i_max_s: float, delivery: float) -> ChannelRun:
    return ChannelRun(
        sensors=sensors,
        i_max_s=i_max_s,
        delivery=delivery,
        utilisation=0.02,
        routing_airtime_s=50.0,
        data_airtime_s=5.0,
        other_airtime_s=0.0,
        busiest_duty=0.005,
        queue_drops=0,
        collisions=0,
        measure_s=3600.0,
    )


def _networks(i_max_s: float) -> list[ChannelRun]:
    """Four networks per count: all deliver at 4 sensors, three at 8, two at
    14 and none at 20."""
    return [
        _point(n, i_max_s, 0.97 if k < good else 0.90)
        for n, good in ((4, 4), (8, 3), (14, 2), (20, 0))
        for k in range(4)
    ]


def test_capacity_is_the_count_half_the_networks_still_deliver_at():
    runs = _networks(1800.0)
    assert capacity(runs, 1800.0) == 14
    assert capacity([_point(4, 60.0, 0.9)], 60.0) is None


def test_the_page_says_how_many_networks_deliver_at_the_capacity():
    """The count alone claims too much: at 30-minute adverts a third of the
    networks miss the target there."""
    from wayfinder_sim.showcase import showcase_dict

    data = showcase_dict(showcase(_networks(60.0) + _networks(1800.0)))
    slow = data["headlines"][1]
    assert slow["value"] == "14"
    assert slow["detail"].startswith("2 of 4 random networks deliver")
    # One point per count, not one per network.
    assert data["charts"][0]["series"][0]["x"] == [4, 8, 14, 20]


def test_the_page_says_so_when_even_the_smallest_count_fails():
    from wayfinder_sim.showcase import showcase_dict

    failing = [_point(4, 60.0, d) for d in (0.97, 0.9, 0.9)]
    fast = showcase_dict(showcase(failing + _networks(1800.0)[:3]))["headlines"][0]
    assert fast["value"] == "<4"
    assert fast["detail"].startswith("1 of 3 random networks deliver")
    assert fast["detail"].endswith("at 4")


def test_the_page_no_longer_says_it_is_on_the_older_timing():
    from wayfinder_sim.showcase import showcase_dict

    method = showcase_dict(showcase(_networks(60.0) + _networks(1800.0)))["method"]
    assert "older transmit timing" not in method
