"""Pins what `sim/scenarios/crowded_lora.py` claims: a LoRa channel carries a
handful of sensors at 5-minute adverts and collapses past the collision
ceiling, contention short of collapse leaves the advert load at steady state, and the
closed-form ceilings are upper bounds on what the simulation delivers.

It also pins that arrival timing at LoRa's transmit delay of 0 no longer costs
delivery, so nothing in design 50 §4 holds the scenario on tick timing."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from crowded_lora import (
    LORA_TX_DELAY_S,
    TARGET_DELIVERY,
    build_simulation,
    collision_limited_n,
    duty_limited_n,
    median_run,
    run_point,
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


def test_the_published_sweep_is_on_tick_timing_at_loras_delay():
    sim, _, _ = build_simulation(2, 900.0, seed=0)
    assert sim.timing == "tick"
    # Both LoRa drivers send at once (design 50 §3.2), so the scenario's
    # links carry LoRa's delay of 0, ready for arrival timing.
    assert LORA_TX_DELAY_S == 0.0
    assert all(link.tx_delay_s == LORA_TX_DELAY_S for link in sim.links)


def test_arrival_timing_delivers_what_tick_timing_does():
    """wf-qbii, fixed by design 60. Every neighbour of a sender receives its
    advert at the same instant. While each answered at once, the answers
    collided at the sender, it never learned that anyone heard it, and on some
    fields a sensor never routed at all: 4 sensors at 30-minute adverts had a
    median of 0.29, and seeds of 2 sensors had 0."""
    two = [run_point(2, 1800.0, seed=s, timing="arrival").delivery for s in HELD_SEEDS]
    assert min(two) >= TARGET_DELIVERY
    for sensors in (4, 6):
        assert median_run(sensors, 1800.0, timing="arrival").delivery >= TARGET_DELIVERY
