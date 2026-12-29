"""Pins what `sim/scenarios/valley_rescue.py` shows, on a few seeds. The spread
over forty is the script's job."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from valley_rescue import (
    ONE_GATEWAY,
    ONE_MESH,
    TWO_GATEWAYS,
    TWO_GATEWAYS_KEEPALIVE,
    run_rescue,
)
from wayfinder_sim.gateway import TAKEOVER_S

SEEDS = (0, 1, 2)


def test_one_gateway_is_a_single_point_of_failure():
    outcome = run_rescue(ONE_GATEWAY, 0)
    assert outcome.before > 0.99
    assert outcome.outage == 0.0
    assert outcome.silent_s >= 60.0
    assert outcome.after > 0.3


def test_a_second_gateway_brings_the_call_back_in_seconds():
    for seed in SEEDS:
        outcome = run_rescue(TWO_GATEWAYS, seed)
        assert outcome.failed == "box-1"
        assert TAKEOVER_S <= outcome.silent_s < TAKEOVER_S + 1.0
        assert outcome.outage > 0.9
        assert outcome.after > 0.9


def test_one_mesh_finds_its_own_way_over_the_ridge():
    outcome = run_rescue(ONE_MESH, 0)
    assert outcome.before > 0.99
    assert 0.0 < outcome.silent_s < 60.0


def test_a_looping_call_does_not_drown_the_adverts_that_end_the_loop():
    """wf-laeb: three radios passed this call round for 40 s, and their own
    frames kept the second box's adverts off the air."""
    outcome = run_rescue(TWO_GATEWAYS_KEEPALIVE, 27, mac_seed=27)
    assert outcome.silent_s <= TAKEOVER_S + 2.0
