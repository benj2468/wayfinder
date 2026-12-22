"""Steering a running mesh. Drives the real simulator, because what is under
test is that a pick reaches a real router and changes where packets go."""

from __future__ import annotations

import numpy as np
import pytest

pytest.importorskip("simpy")
pytest.importorskip("wayfinder_py")

from wayfinder_ml import steering
from wayfinder_ml.schema import NO_LABEL
from wayfinder_ml.steering_baseline import TRAFFIC, Episode, paired_change
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.randomise import draw_field
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import diamond


def _diamond() -> Simulation:
    """src reaches dst through either of two equal relays."""
    nodes = [Node(n) for n in ("src", "up", "down", "dst")]
    return Simulation(nodes, diamond("src", "up", "down", "dst", PerfectWire()))


def _always_via(relay: str) -> steering.Policy:
    def policy(instant: steering.Instant) -> np.ndarray:
        return np.array(
            [
                neighbours.index(relay)
                if (node, dest) == ("src", "dst") and relay in neighbours
                else NO_LABEL
                for node, dest, neighbours in instant.rows
            ]
        )

    return policy


@pytest.mark.parametrize("relay", ["up", "down"])
def test_a_policy_decides_which_relay_carries_the_traffic(relay: str) -> None:
    sim = _diamond()
    steering.steer(sim, _always_via(relay))
    flow = sim.stream("src", "dst", rate_hz=5, start_s=10, duration_s=5)
    sim.run(until_s=17)

    assert flow.delivery_ratio() == 1.0
    assert {flow.hops(seq)[0].to for seq, _ in flow.sent} == {relay}


def test_observed_rows_line_up_with_the_feature_batch() -> None:
    sim = draw_field(3).build_simulation()
    sim.run(until_s=10)
    instant = steering.observe(sim)

    assert instant.batch.rows == len(instant.rows) > 0
    filled = [len(neighbours) for _, _, neighbours in instant.rows]
    assert instant.batch.mask.sum(axis=1).tolist() == filled
    assert np.isfinite(instant.true_cost()).sum(axis=1).max() > 1


def test_a_powered_off_node_is_not_steered() -> None:
    sim = _diamond()
    sim.fail_node("up", at_s=5)
    sim.run(until_s=6)
    assert "up" not in {node for node, _, _ in steering.observe(sim).rows}


@pytest.mark.parametrize(
    "policy",
    [steering.by_tq, steering.by_any_path, steering.by_truth, steering.by_design_41],
)
def test_a_policy_only_picks_filled_slots(policy: steering.Policy) -> None:
    sim = draw_field(3).build_simulation()
    sim.run(until_s=10)
    instant = steering.observe(sim)
    slots = policy(instant)
    picked = slots != NO_LABEL
    assert picked.any()
    assert instant.batch.mask[np.flatnonzero(picked), slots[picked]].all()


def test_leaving_every_row_to_the_router_changes_nothing() -> None:
    """Observing and handing back no pick must not perturb the run."""
    draw = draw_field(3, traffic=TRAFFIC)

    def received(steered: bool) -> list[dict[int, float]]:
        sim = draw.build_simulation()
        if steered:
            steering.steer(sim, lambda i: np.full(len(i.rows), NO_LABEL))
        sim.run(until_s=30)
        return [f.received for f in sim.flows]

    assert received(steered=True) == received(steered=False)


def _episode(policy: str, seed: int, delivered: int) -> Episode:
    fates = {"delivered": delivered, "lost_on_air": 10 - delivered}
    return Episode("default", policy, seed, fates, 10, 1.0)


def test_paired_change_compares_the_same_fields() -> None:
    base = [_episode("router", s, 5) for s in range(4)]
    better = [_episode("model", s, 7) for s in reversed(range(4))]
    assert paired_change(better, base) == pytest.approx((0.2, 0.2, 0.2))
    with pytest.raises(ValueError, match="same fields"):
        paired_change(better[:3], base)
