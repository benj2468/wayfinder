"""Steering a running mesh: a pick has to reach a real router and change where
packets go."""

from __future__ import annotations

from types import SimpleNamespace

import numpy as np
import pytest

pytest.importorskip("simpy")
pytest.importorskip("wayfinder_py")

from wayfinder_ml import delivery_steering as ds
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import diamond


@pytest.mark.parametrize("relay", ["up", "down"])
def test_a_policy_decides_which_relay_carries_the_traffic(relay: str) -> None:
    nodes = [Node(n, track_data=True) for n in ("src", "up", "down", "dst")]
    sim = Simulation(nodes, diamond("src", "up", "down", "dst", PerfectWire()))
    flow = sim.stream("src", "dst", rate_hz=5, start_s=5, duration_s=40)

    def policy(seen, batch):
        return np.array(
            [
                hops.index(relay) if dest == "dst" and relay in hops else ds.NO_LABEL
                for _, dest, hops in seen[1]
            ]
        )

    ds.steer(sim, ["src"], policy)
    sim.run(until_s=46)
    late = [seq for seq, t in flow.sent if t > 25]
    assert late and {flow.hops(seq)[0].to for seq in late} == {relay}


def test_exits_and_returns() -> None:
    on = [(float(t), t < 10 or 20 <= t < 22) for t in range(40)]
    assert ds.exits_and_returns(on) == (2, 1)
    assert ds.exits_and_returns([(0.0, False), (9.0, False)]) == (0, 0)
    # A gap shorter than CLEAR_S is not an exit.
    assert ds.exits_and_returns([(0.0, True), (3.0, False), (4.0, True)]) == (0, 0)


def test_where_failing_leaves_other_rows_to_the_router() -> None:
    cand = np.zeros((2, ds.MAX_PATHS, len(ds.CANDIDATE_FEATURES)), dtype=np.float32)
    mask = np.zeros((2, ds.MAX_PATHS), dtype=bool)
    mask[:, :2] = True
    cand[..., ds.CANDIDATE_FEATURES.index("delivery")] = 1.0
    cand[..., ds.CANDIDATE_FEATURES.index("delivery_judged")] = (
        np.log1p(ds.FAILING_MIN_JUDGED) / ds.LOG_SCALE
    )
    cand[0, 1, ds.CANDIDATE_FEATURES.index("delivery")] = 0.0
    batch = SimpleNamespace(candidates=cand, mask=mask)
    picks = ds.where_failing(lambda _, b: np.zeros(2, dtype=int))(None, batch)
    assert list(picks) == [0, ds.NO_LABEL]
