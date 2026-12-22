"""Pins what `sim/scenarios/crowded_lora.py` claims: a LoRa channel carries a
handful of sensors at 5-minute adverts and collapses past the collision
ceiling, contention short of collapse leaves the advert load at steady state, and the
closed-form ceilings are upper bounds on what the simulation delivers.

It also pins why the scenario is still on tick timing (design 50 §4, PR 2):
§4's criterion itself (arrival timing at LoRa's transmit delay of 0 more than
halves delivery on the sweep's seeds), and the mechanism behind it (a sensor
never hears the gateway echo its own advert, so on some fields it never
routes at all)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from crowded_lora import (
    GATEWAY,
    LORA_TX_DELAY_S,
    MEASURE_S,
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


def test_arrival_timing_more_than_halves_delivery_so_the_scenario_is_held():
    """Design 50 §4's criterion, on the seeds the published sweep uses: a
    scenario stays on tick timing while arrival timing at its radio's delay
    more than halves its delivery. Four sensors at 30-minute adverts meet it
    (1.00 -> 0.25 today). When this fails, §4 no longer holds the scenario back
    and it can move to arrival timing."""
    tick = median_run(4, 1800.0)
    arrival = median_run(4, 1800.0, timing="arrival")
    assert arrival.delivery < 0.5 * tick.delivery


def test_arrival_timing_loses_the_gateways_echo():
    """The mechanism behind the hold (wf-qbii), not §4's criterion itself. Two
    sensors and a gateway, adverts every 15 minutes, seeds 0-9. On tick timing
    every seed delivers; under arrival timing the gateway and the other sensor
    forward a sensor's advert at the same instant, the nearer sensor's copy
    wins the capture, and the gateway's echo (what proves the link works both
    ways) never arrives, so on some fields a sensor never routes at all. The
    median at this point does not halve; the per-seed failures and seed 3's
    one-way routes are what pin the cause."""
    tick = [run_point(2, 900.0, seed=s).delivery for s in HELD_SEEDS]
    arrival = [
        run_point(2, 900.0, seed=s, timing="arrival").delivery for s in HELD_SEEDS
    ]
    assert min(tick) >= TARGET_DELIVERY
    assert sum(d < 0.5 for d in arrival) >= 2

    # Seed 3: the gateway learns both sensors, neither sensor learns it.
    sim, _, warmup_s = build_simulation(2, 900.0, seed=3, timing="arrival")
    sim.run(until_s=warmup_s + MEASURE_S)
    for sensor in ("s1", "s2"):
        assert sim.next_hop(GATEWAY, sensor) == sensor
        assert sim.next_hop(sensor, GATEWAY) is None
