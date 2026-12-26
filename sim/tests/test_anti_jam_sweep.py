"""Pins what `sim/scenarios/anti_jam_sweep.py` claims: a mesh with one radio
jammed moves to a clear channel whole, and one without the coordination
does not.

The full sweep (forty fields) is the script's job. These run its smallest
field, and check how runs are summarised.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from random import Random

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from anti_jam_sweep import (
    ARMS,
    ATTACKS,
    CHANNELS,
    COMPARED,
    Run,
    homes,
    plan_for,
    run_field,
    summarise,
)
from wayfinder_sim.agility import ChannelAgent, Policy

SMALL_SEED = 2
"""Seven radios: the cheapest field in the range."""


def test_every_attack_is_run_with_and_without_the_rule():
    assert set(COMPARED) == set(ATTACKS)
    for arms in COMPARED.values():
        assert {"fixed", "together"} <= set(arms) <= set(ARMS)


def test_each_field_has_its_own_channel_order():
    assert plan_for(1).channels != plan_for(2).channels
    assert set(plan_for(1).channels) == set(plan_for(2).channels)


def test_radios_a_whole_plan_apart_are_on_one_channel():
    def at(epoch: int) -> ChannelAgent:
        return ChannelAgent(plan_for(1), Policy(), Random(0), now_s=0.0, epoch=epoch)

    assert homes([at(0), at(CHANNELS)]) == {0}
    assert homes([at(0), at(CHANNELS + 1)]) == {0, 1}


def test_a_mesh_with_one_radio_jammed_moves_whole():
    run = run_field(SMALL_SEED, "spot", "together")
    assert run.regrouped_s is not None
    assert run.regrouped_s < 15.0
    assert (run.moves, run.gathered_s) == (1, 0.0)


def test_a_radio_moving_alone_leaves_the_mesh():
    run = run_field(SMALL_SEED, "spot", "alone")
    assert run.regrouped_s is None
    assert run.gathered_s is None


def test_an_undisturbed_mesh_stays_put():
    run = run_field(SMALL_SEED, "quiet", "together")
    assert (run.moves, run.searches, run.state_airtime) == (0, 0, 0.0)


def test_a_run_that_never_regrouped_is_counted_not_averaged():
    base = Run(
        seed=0,
        attack="spot",
        arm="together",
        radios=7,
        before=1.0,
        during=0.5,
        after=1.0,
        regrouped_s=6.0,
        gathered_s=0.0,
        moves=1,
        searches=0,
        state_airtime=0.001,
    )
    never = dataclasses.replace(base, seed=1, during=0.0, regrouped_s=None, moves=0)
    (s,) = summarise([base, never])
    assert (s.fields, s.escaped, s.escape_median_s) == (2, 1, 6.0)
    assert (s.gathered, s.moved, s.during) == (2, 1, 0.25)
