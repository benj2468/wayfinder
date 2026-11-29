"""Pins what `sim/scenarios/failover.py` claims.

The scenario is a plain script, so its numbers could drift with the engine
unnoticed. Pinned here are the facts the results page states: the mesh routes
around a dead relay without help, the healed path avoids it, a rebooted relay
relearns the mesh, and keep-alives shorten the worst case.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from failover import (
    DEFAULT_TRICKLE,
    FAIL_AT_S,
    run_failover,
)


def test_the_mesh_routes_around_a_dead_relay_and_the_relay_rejoins():
    run = run_failover(seed=0)
    assert run.recovered_s is not None
    assert run.recovered_s < 30.0
    assert run.path_after is not None
    assert run.victim not in run.path_after
    assert run.rejoin_s is not None and run.rejoin_s < 10.0
    # Until the dead relay's path ages out (about 10 s) selection may go back to
    # it (see the dip test below), so the stretch measured starts after that.
    healed = FAIL_AT_S + max(run.recovered_s, 10.0)
    assert run.flow.delivery_ratio(healed, healed + 10.0) >= 0.9


@pytest.mark.parametrize("seed", range(4))
def test_the_flap_back_to_a_dead_relay_stays_small(seed):
    # Known defect: the dead relay's TQ is frozen at its last value, so a live
    # path whose TQ dips below it loses selection back until the dead one ages
    # out. This pins the size of that dip over the 10 s from the reroute, so it
    # cannot grow unnoticed (0.83 to 0.99 on these seeds, design 30 §9). A fix
    # should raise the bound to 0.9.
    run = run_failover(seed, recover_at_s=None, duration_s=FAIL_AT_S + 25)
    assert run.recovered_s is not None
    rerouted = FAIL_AT_S + run.recovered_s
    assert run.flow.delivery_ratio(rerouted, rerouted + 10.0) >= 0.8


def test_keepalives_shorten_the_worst_case():
    seeds = range(4)
    plain = [
        run_failover(s, recover_at_s=None, duration_s=FAIL_AT_S + 60).recovered_s
        for s in seeds
    ]
    with_ka = [
        run_failover(
            s,
            DEFAULT_TRICKLE,
            keepalive_ms=250,
            recover_at_s=None,
            duration_s=FAIL_AT_S + 60,
        ).recovered_s
        for s in seeds
    ]
    assert None not in plain and None not in with_ka
    assert max(with_ka) < max(plain)
    assert max(with_ka) < 3.0
