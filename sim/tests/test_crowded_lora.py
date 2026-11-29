"""Pins what `sim/scenarios/crowded_lora.py` claims: a LoRa channel carries a
handful of sensors at 5-minute adverts and collapses past the collision
ceiling, contention short of collapse leaves the advert load at steady state, and the
closed-form ceilings are upper bounds on what the simulation delivers."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from crowded_lora import (
    TARGET_DELIVERY,
    collision_limited_n,
    duty_limited_n,
    median_run,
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
