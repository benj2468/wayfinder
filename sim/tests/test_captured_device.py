"""Pins what `sim/scenarios/captured_device.py` claims on the results page:
a captured radio that ignores its own revocation is still shut out by the
members once HQ alone is told, no outsider's packet is accepted, and a
legitimate newcomer gets in."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from captured_device import (
    FOREIGN,
    HQ,
    NEWCOMER,
    OUTSIDERS,
    TEAM,
    build_simulation,
    run_capture,
    run_sweep,
    showcase,
)


@pytest.fixture(scope="module")
def run():
    return run_capture(seed=0)


def test_the_captured_radio_is_excluded_by_the_members(run):
    assert run.all_know_s is not None and run.all_know_s < 5.0
    assert run.excluded_s is not None and run.excluded_s < 5.0
    assert run.accepted_after_exclusion == 0


def test_no_outsider_packet_is_accepted(run):
    for name in OUTSIDERS:
        assert run.outsider_flows[name].sent, name
        assert not run.outsider_flows[name].received, name


def test_a_legitimate_newcomer_joins(run):
    assert run.newcomer_joined_s is not None and run.newcomer_joined_s < 5.0
    assert run.outsider_flows[NEWCOMER].received


def _macs(**kwargs) -> list[bytes]:
    sim = build_simulation(**kwargs)
    return [bytes(sim.mac(n).bytes) for n in (HQ, TEAM, FOREIGN)]


def test_each_seed_draws_its_signed_radios_an_ogm_schedule():
    """wf-k9ff: a signed radio's MAC comes from its key, and a router seeds its
    Trickle jitter from its MAC, so one mesh root gave every seed one schedule."""
    one, two = _macs(seed=1), _macs(seed=2)
    assert all(a != b for a, b in zip(one, two))
    assert one == _macs(seed=1)


def test_a_mac_seed_draws_another_schedule_for_the_same_seed():
    assert _macs(seed=1, mac_seed=2) == _macs(seed=2)


def test_a_packet_in_flight_at_the_exclusion_is_not_accepted_after_it():
    # Told directly, every member excludes the radio at once, with a packet it
    # had already sent still crossing the mesh.
    assert run_capture(0, notify=None, joiners=False).accepted_after_exclusion == 0


def test_the_page_quotes_the_joiners_over_the_sweep_not_one_run(run):
    """wf-t3q6: the outsider and new-member headlines came from the drawn run
    alone, while the page's other headline was a median over the sweep."""
    sweep = run_sweep((0, 1))
    hq_only = sweep[0]
    assert all(r.outsider_flows for r in hq_only.runs)
    page = showcase(run, sweep)
    _, outsiders, newcomer = page.headlines
    sent = sum(len(r.outsider_flows[n].sent) for r in hq_only.runs for n in OUTSIDERS)
    assert outsiders.value == "0"
    assert f"of {sent} sent" in outsiders.detail and "over 2 runs" in outsiders.detail
    assert "median over 2 runs" in newcomer.detail
