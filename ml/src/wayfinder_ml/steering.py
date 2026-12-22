"""Letting a policy choose the next hops of a running simulated mesh.

Everything else in this package scores a policy *offline*: it freezes the
state a router reached under its own choices and asks what the policy would
have picked there. That leaves out what a pick does next. A steered node
re-floods the path it now uses, its neighbours re-rank on that, and the state
the policy sees a second later is one it caused. This module closes the loop:
every `period_s`, every router's state is turned into the same feature rows
training uses, the policy picks a slot per row, and the pick is handed to the
real router (`PyDriver.prefer_next_hop`, design 59). Delivery is then whatever
the mesh's own forwarding does with it.

A pick only orders paths the router already holds and would accept, so a
policy can cost a worse path but never an unproven or expired one.

numpy only: a policy that needs torch brings it along in its closure
(`steering_baseline.model_policy`).
"""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Callable, Sequence
from typing import Any

import numpy as np

from .features import RouterSnapshot, build_batch
from .generate import (
    LABEL_COST,
    costs_via,
    held_graphs,
    labelling_graph,
    router_snapshot,
)
from .oracle import Edge, costs_to
from .path_metric import DESIGN_41, METRICS, path_values
from .schema import CANDIDATE_FEATURES, MAX_PATHS, NO_LABEL, FeatureBatch, concat

PERIOD_S = 0.25
"""How often every node's picks are refreshed. A default node's OGMs come at
most every 200 ms, so its TQs change no faster than this by much."""


@dataclasses.dataclass(frozen=True)
class Instant:
    """Every router's choices at one moment of a running simulation."""

    sim: Any
    snapshots: tuple[RouterSnapshot, ...]
    batch: FeatureBatch
    """One row per `(node, destination)` with at least one candidate, as in
    training, but unlabelled: `label` is all `NO_LABEL` and `cost` all `inf`,
    because a policy that reads the truth has to ask for it (`held_cost`)."""
    rows: tuple[tuple[str, str, tuple[str, ...]], ...]
    """`(node, destination, candidate neighbours in slot order)` per row."""

    def truth(self) -> dict[Edge, float]:
        """Every link's true delivery right now: what no router can see."""
        return labelling_graph(self.sim, [s.node for s in self.snapshots])

    def true_cost(self) -> np.ndarray:
        """`(n, MAX_PATHS)` true `-ln p` through each slot, if everyone after
        it took the best path the *radios* allow, which no router down the
        line may hold. The labels before schema version 4 were this."""
        graph = self.truth()
        return self._cost(graph, {d: graph for _, d, _ in self.rows})

    def held_cost(self) -> np.ndarray:
        """`(n, MAX_PATHS)` true `-ln p` through each slot, if everyone after
        it took the best path the *routers* hold between them, which is what
        the labels are priced in (`generate.held_graphs`). Every node taking
        its lowest is a shortest path, so nothing loops."""
        return self.held_cost_over(self.truth())

    def held_cost_over(self, delivery: dict[Edge, float]) -> np.ndarray:
        """`held_cost`, with each link's delivery taken from `delivery` instead
        of the truth."""
        return self._cost(delivery, held_graphs(self.snapshots, delivery))

    def _cost(
        self, graph: dict[Edge, float], over: dict[str, dict[Edge, float]]
    ) -> np.ndarray:
        onward = {d: costs_to(g, d, LABEL_COST) for d, g in over.items()}
        via = {s.node: costs_via(s, graph, onward) for s in self.snapshots}
        cost = np.full((len(self.rows), MAX_PATHS), math.inf)
        for i, (node, dest, neighbours) in enumerate(self.rows):
            for slot, neighbour in enumerate(neighbours):
                cost[i, slot] = via[node][dest, neighbour]
        return cost


Policy = Callable[[Instant], np.ndarray]
"""The slot to use for each of an `Instant`'s rows, `(n,)` ints, or `NO_LABEL`
to leave that row to the router's own ranking."""


def observe(sim: Any, nodes: Sequence[str] | None = None) -> Instant:
    """Every powered-on router's current choices."""
    names = [n for n in (nodes or sim.node_names) if sim.is_up(n)]
    snapshots = tuple(router_snapshot(sim, n) for n in names)
    rows = tuple(
        (s.node, o.originator, tuple(p.neighbor for p in o.paths[:MAX_PATHS]))
        for s in snapshots
        for o in s.originators
        if o.paths
    )
    batch = concat([build_batch(s, best_next_hop={}, cost_via={}) for s in snapshots])
    return Instant(sim=sim, snapshots=snapshots, batch=batch, rows=rows)


def apply(instant: Instant, slots: np.ndarray) -> None:
    """Hand each row's pick to its router."""
    sim = instant.sim
    for (node, dest, neighbours), slot in zip(instant.rows, slots, strict=True):
        pick = None if slot == NO_LABEL else sim.mac(neighbours[slot])
        sim.driver(node).prefer_next_hop(sim.mac(dest), pick)


def steer(
    sim: Any, policy: Policy, *, period_s: float = PERIOD_S, start_s: float = 0.0
) -> None:
    """Have `policy` choose every node's next hops from `start_s` on."""

    def act() -> None:
        instant = observe(sim)
        if instant.rows:
            apply(instant, policy(instant))

    sim.every(period_s, act, start_s=start_s)


def by_tq(instant: Instant) -> np.ndarray:
    """The highest TQ: the router's own rule, applied from outside. The gap
    between a mesh steered by this and an unsteered one is what steering
    itself costs (picks up to a period old), before any policy is judged."""
    tq = instant.batch.candidates[:, :, CANDIDATE_FEATURES.index("tq")]
    return _best(np.where(instant.batch.mask, tq, -np.inf))


def by_any_path(instant: Instant) -> np.ndarray:
    """The slot whose neighbour has the best true path, whether or not that
    neighbour holds it (`Instant.true_cost`)."""
    return _best(-instant.true_cost())


def by_truth(instant: Instant) -> np.ndarray:
    """The slot on the best path the routers hold between them
    (`Instant.held_cost`): the ceiling for re-ranking their candidates."""
    return _best(-instant.held_cost())


def by_links(estimate: Callable[[Instant], dict[Edge, float]]) -> Policy:
    """The best held path when every node goes by `estimate`'s delivery for
    each link instead of the truth. The estimates are combined along the paths
    here, at once; on real nodes they would travel in the OGMs, a round per
    hop, so this leaves out that delay."""

    def policy(instant: Instant) -> np.ndarray:
        links = {e: min(max(p, 1e-4), 0.9999) for e, p in estimate(instant).items()}
        return _best(-instant.held_cost_over(links))

    return policy


def by_design_41(instant: Instant) -> np.ndarray:
    """Design 41's metric at its fixed point (`path_metric.path_values`) over
    the paths the routers hold, read off the true delivery instead of counted
    echoes. An idealised comparison: a real design 41 has to learn each link's
    delivery over 16 OGMs."""
    graph = instant.truth()
    links = {
        (s.node, link.neighbor): (
            link.ewma_quality / 255,
            # The root of the round trip, as an echo ratio reads it.
            math.sqrt(
                graph.get((s.node, link.neighbor), 0.0)
                * graph.get((link.neighbor, s.node), 0.0)
            ),
        )
        for s in instant.snapshots
        for link in s.links
        if link.ewma_quality is not None
    }
    step = METRICS[DESIGN_41]
    values = {
        dest: path_values({e: links[e] for e in steps if e in links}, dest, step)
        for dest, steps in held_graphs(instant.snapshots, graph).items()
    }
    score = np.full((len(instant.rows), MAX_PATHS), -np.inf)
    for i, (node, dest, neighbours) in enumerate(instant.rows):
        for slot, via in enumerate(neighbours):
            link = links.get((node, via))
            onward = values.get(dest, {}).get(via)
            if link is not None and onward is not None:
                score[i, slot] = step(onward, *link)
    return _best(score)


def _best(score: np.ndarray) -> np.ndarray:
    """The slot with the highest score per row, `NO_LABEL` where every slot
    is `-inf`."""
    if not len(score):
        return np.zeros(0, dtype=np.int8)
    slot = score.argmax(axis=1)
    return np.where(np.isfinite(score.max(axis=1)), slot, NO_LABEL).astype(np.int8)
