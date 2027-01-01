"""Pins what `sim/scenarios/failover.py` claims.

The scenario is a plain script, so its numbers could drift with the engine
unnoticed. Pinned here are the facts the results page states: the mesh routes
around a dead relay without help, the healed path avoids it, a rebooted relay
relearns the mesh, and keep-alives shorten the worst case.

The scenario runs under design 50's arrival timing, so each fact is stated
over `SEEDS` (as a count of seeds or a median), not on one seed: under tick
timing a single seed's result was partly a draw of the nodes' boot phases.
"""

from __future__ import annotations

import statistics
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from failover import (
    DEFAULT_TRICKLE,
    FAIL_AT_S,
    SHOWCASE_SEED,
    SweepPoint,
    build_simulation,
    run_failover,
    showcase,
)

SEEDS = range(10)


def test_the_scenario_runs_under_arrival_timing():
    # Design 50 §4, PR 2: the lab's grid stands for no particular radio, so it
    # takes the 10 ms default transmit delay.
    sim = build_simulation()
    assert sim._timing == "arrival"
    assert {link.tx_delay_s for link in sim._links} == {0.010}


def test_the_showcase_run_kills_the_relay_the_sandbox_preset_kills():
    # The published sandbox scenario kills the lab run's victim on the same
    # path, and the page's preset pins that to n12 (test_sandbox_presets.py),
    # on a seed where the sandbox's own stream crosses n12.
    run = run_failover(SHOWCASE_SEED, recover_at_s=None, duration_s=FAIL_AT_S + 1)
    assert run.path_before == ("team", "n12", "n01", "hq")
    assert run.victim == "n12"


@pytest.mark.parametrize("seed", SEEDS)
def test_the_mesh_routes_around_a_dead_relay_and_the_relay_rejoins(seed):
    run = run_failover(seed)
    assert run.recovered_s is not None
    assert run.recovered_s < 30.0
    assert run.path_after is not None
    assert run.victim not in run.path_after
    assert run.rejoin_s is not None and run.rejoin_s < 10.0
    healed = FAIL_AT_S + run.recovered_s
    assert run.flow.delivery_ratio(healed, healed + 10.0) >= 0.9


def test_a_reroute_does_not_go_back_to_the_dead_relay():
    # The dead relay's path keeps the TQ of its last OGM until it ages out, so
    # ranked by TQ alone it won selection back whenever the live path dipped
    # below that (wf-166). It now ranks below a path still delivering (design
    # 34), so the 10 s from the reroute stay clean.
    ratios = []
    for seed in SEEDS:
        run = run_failover(seed, recover_at_s=None, duration_s=FAIL_AT_S + 25)
        assert run.recovered_s is not None
        rerouted = FAIL_AT_S + run.recovered_s
        ratios.append(run.flow.delivery_ratio(rerouted, rerouted + 10.0))
    assert statistics.median(ratios) >= 0.9
    assert min(ratios) >= 0.9


def test_keepalives_shorten_the_worst_case():
    plain = [
        run_failover(s, recover_at_s=None, duration_s=FAIL_AT_S + 60).recovered_s
        for s in SEEDS
    ]
    with_ka = [
        run_failover(
            s,
            DEFAULT_TRICKLE,
            keepalive_ms=250,
            recover_at_s=None,
            duration_s=FAIL_AT_S + 60,
        ).recovered_s
        for s in SEEDS
    ]
    assert None not in plain and None not in with_ka
    assert max(with_ka) < max(plain)
    assert max(with_ka) < 3.0


def test_the_rejoin_and_summary_reroute_come_from_the_sweep_not_the_drawn_run():
    # wf-t3q6: the drawn run is one seed, picked to match the sandbox preset,
    # so the page quotes its rejoin and reroute times from the sweep's
    # default-setting failures, each of which reboots its relay.
    seeds = range(3)
    default = SweepPoint(
        "ogm", DEFAULT_TRICKLE[1], tuple(run_failover(s) for s in seeds)
    )
    ka = SweepPoint(
        "keepalive",
        250,
        tuple(
            run_failover(
                s, keepalive_ms=250, recover_at_s=None, duration_s=FAIL_AT_S + 60
            )
            for s in seeds
        ),
    )
    drawn = run_failover(SHOWCASE_SEED)
    page = showcase(drawn, [default, ka])
    rejoin = next(h for h in page.headlines if h.label == "to rejoin after a reboot")
    assert rejoin.value == f"{statistics.median(default.rejoins_s):.2f} s"
    assert f"over {len(seeds)} reboots" in (rejoin.detail or "")
    assert f"in {default.median_s:.1f} s" in page.summary
