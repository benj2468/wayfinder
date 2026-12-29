"""Simulation -> dataset shards. The repo-bound half of the pipeline.

Data comes from `wayfinder_sim`, which already drives *real* routers: each node
is a `wayfinder_py.PyDriver` wrapping the actual `wayfinder_tick_driver::
Driver`, ticked against Python-side mobility and channel models. So the
features are a real router's real state, not a reimplementation of BATMAN in
Python that would drift from the shipped engine.

The labels come from `oracle`, using ground truth the same simulation holds:
true positions, true per-pair delivery probability, and which nodes are
captured insiders dropping data (`labelling_graph`). Training therefore
teaches the router's noisy, delayed view to predict what a perfectly-informed
router would have done — supervised imitation of a privileged expert, which
needs no reward shaping and no environment interaction loop.

Sampling one instant costs one channel graph plus one Dijkstra per
destination, shared across every node — so per-node cost is the feature walk
alone, and a scenario can be sampled densely without the labeling dominating.
"""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Callable, Iterator, Sequence
from itertools import combinations
from typing import Any

import numpy as np
from wayfinder_sim import NoLinkError

from .features import (
    LinkObservation,
    OriginatorObservation,
    PathObservation,
    RouterSnapshot,
    build_batch,
)
from .oracle import Edge, LinkCost, best_next_hops, costs_to, delivery_cost, withhold
from .schema import MAX_PATHS, FeatureBatch, concat, empty

LABEL_COST: LinkCost = delivery_cost
"""The cost the labels and the `cost` column are priced in: `-ln p`, whose sum
along a path ranks paths by what they deliver when no hop re-sends a lost
frame, which none on wayfinder's data path does (wf-8vpj). Up to schema version
2 this was ETX, which labelled a direct link over a relay delivering more
(wf-92p2); changing it is a schema version bump, since every shard's labels
and costs mean something else. So is changing what each edge's `p` is read
from (`channel_graph`): version 4 reads it from a link's long-run delivery
rather than one channel sample (wf-lb7e)."""


def channel_graph(sim: Any, nodes: Sequence[str]) -> dict[Edge, float]:
    """Ground-truth delivery probability for every linked pair, both
    directions.

    Each edge is `Simulation.average_delivery`: what the link delivers in the
    long run with its ends where they stand now, multipath and per-frame noise
    averaged away. Not one `sample_channel`, which on a faded field is the
    echo of an instant, so a model trained on it learns to guess echoes
    (wf-lb7e). It draws on no random stream, so building the answer key never
    perturbs the simulated deliveries the features are drawn from. Pairs with
    no link between them are omitted rather than recorded as zero: the oracle
    reads absence as "no link" and a zero as "a link that currently delivers
    nothing", and those differ.

    Catches only `NoLinkError`, not `ValueError` generally — a channel model
    that raises `ValueError` for a real bug (a bad parameter, a math-domain
    error) must propagate as a hard failure, not get silently reinterpreted as
    "these two nodes aren't linked."
    """
    graph: dict[Edge, float] = {}
    for a, b in combinations(nodes, 2):
        try:
            delivery = sim.average_delivery(a, b)
        except NoLinkError:
            continue  # not linked
        graph[(a, b)] = delivery
        graph[(b, a)] = delivery
    return graph


def labelling_graph(sim: Any, nodes: Sequence[str]) -> dict[Edge, float]:
    """The graph the oracle labels against: `channel_graph`, with each edge
    out of a node that is misbehaving right now (`Simulation.insider`)
    discounted by the share of directed data it withholds.

    Read at the sampled instant, so a relay captured mid-episode loses the
    label from its onset and not before. A delaying insider is priced as
    honest: `Insider.unicast_loss` counts only frames withheld outright.
    """
    return withhold(channel_graph(sim, nodes), _losses(sim, nodes))


def _losses(sim: Any, nodes: Sequence[str]) -> dict[str, float]:
    """Each node misbehaving right now -> the share of directed data it
    withholds."""
    loss = {}
    for node in nodes:
        insider = sim.insider(node)
        if insider is not None:
            loss[node] = insider.unicast_loss()
    return loss


def router_snapshot(sim: Any, node: str) -> RouterSnapshot:
    """Read `node`'s observable router state out of a running simulation.

    Router state is keyed by MAC while the oracle and topology are written in
    node names, so every identifier is translated on the way out — otherwise
    the features and the labels could not be joined.
    """
    driver = sim.driver(node)

    def name_of(mac: Any) -> str:
        resolved = sim.node_for_mac(mac)
        if resolved is None:
            # Every MAC a simulated router holds was assigned to a simulated
            # node. One that does not resolve means the mapping is wrong, and
            # dropping it would quietly shrink the dataset instead.
            raise ValueError(
                f"router state names {mac}, which does not belong to any node"
            )
        return resolved

    ledger = {
        (dest, hop): (ratio, judged)
        for dest, hop, ratio, judged in driver.delivery_ratios()
    }

    def path_observation(dest: Any, path: Any) -> PathObservation:
        delivery, judged = ledger.get((dest, path.neighbor), (None, 0))
        return PathObservation(
            neighbor=name_of(path.neighbor),
            last_tq=path.last_tq,
            last_seqno=path.last_seqno,
            last_heard_ms=path.last_heard_ms,
            interval_estimate_ms=path.interval_estimate_ms,
            delivery=delivery,
            delivery_judged=judged,
        )

    originators = tuple(
        OriginatorObservation(
            originator=name_of(record.originator),
            last_heard_ms=record.last_heard_ms,
            last_seqno=record.last_seqno,
            max_tq=record.max_tq,
            best_next_hop=None
            if record.best_next_hop is None
            else name_of(record.best_next_hop),
            paths=tuple(
                path_observation(record.originator, path) for path in record.paths
            ),
        )
        for record in driver.originator_table()
    )

    links = tuple(
        LinkObservation(
            neighbor=name_of(record.neighbor),
            iface_idx=record.iface_idx,
            ewma_quality=record.ewma_quality,
            sample_count=record.sample_count,
        )
        for record in driver.link_quality_records()
    )

    return RouterSnapshot(
        node=node,
        now_ms=int(sim.env.now),
        originators=originators,
        links=links,
        neighbor_count=driver.neighbor_count(),
        originator_occupancy=driver.originator_occupancy(),
    )


def sample_instant(sim: Any, nodes: Sequence[str] | None = None) -> FeatureBatch:
    """Label every node's current router state against the oracle, and return
    the resulting rows as one batch.

    The channel graph and the per-destination shortest-path solutions are
    computed once and shared across all nodes, since the ground truth at an
    instant is the same for everyone looking at it.
    """
    return _sample(sim, nodes, honest=False).batch


@dataclasses.dataclass(frozen=True)
class AttackedRows:
    """Rows labelled against an attacked field, each paired with the label an
    oracle that saw only the channel would have given it.

    Where the two differ, the attack moved the right answer, and
    `honest_label` names the slot it poisoned: the route that is still the
    best channel path but now runs through an insider withholding data. Those
    rows are the ones a selection policy has to catch the insider on
    (`attack.affected`). Kept beside the batch rather than in it, because it
    is evaluation metadata, not something a router could ever observe.
    """

    batch: FeatureBatch
    honest_label: np.ndarray
    """`(n,)` int8, aligned with `batch`'s rows: the slot of the channel-only
    oracle's next hop, or `NO_LABEL` where that hop was not a candidate."""


def sample_attacked(sim: Any, nodes: Sequence[str] | None = None) -> AttackedRows:
    """`sample_instant`, with each row's honest-field label alongside.

    Both labels come from the same router snapshot, so the rows align by
    construction. On a field with no insider in force they are equal.
    """
    return _sample(sim, nodes, honest=True)


def held_graphs(
    snapshots: Sequence[RouterSnapshot], graph: dict[Edge, float]
) -> dict[str, dict[Edge, float]]:
    """Destination -> the part of `graph` a packet for it can travel: the
    `(node, neighbour)` steps some router holds as a candidate path toward it.

    What the labels are priced over. An oracle free to use any radio link
    sends packets to a neighbour for a path that neighbour does not hold; it
    does something else with them, often sending them straight back. Steering a
    mesh by such labels looped up to a tenth of its packets
    (wf-1fad). Pricing over held steps is schema version 5; changing which
    steps count is another bump."""
    held: dict[str, dict[Edge, float]] = {}
    for s in snapshots:
        for o in s.originators:
            steps = held.setdefault(o.originator, {})
            for path in o.paths[:MAX_PATHS]:
                step = (s.node, path.neighbor)
                if step in graph:
                    steps[step] = graph[step]
    return held


def costs_via(
    snapshot: RouterSnapshot,
    graph: dict[Edge, float],
    onward: dict[str, dict[str, float]],
) -> dict[tuple[str, str], float]:
    """`(destination, neighbour)` -> the cost of leaving `snapshot`'s node
    through each candidate, given `onward[destination][neighbour]`."""
    return {
        (o.originator, path.neighbor): LABEL_COST(
            graph.get((snapshot.node, path.neighbor), 0.0)
        )
        + onward.get(o.originator, {}).get(path.neighbor, math.inf)
        for o in snapshot.originators
        for path in o.paths
    }


def _sample(sim: Any, nodes: Sequence[str] | None, *, honest: bool) -> AttackedRows:
    names = list(nodes) if nodes is not None else list(sim.node_names)
    channel = channel_graph(sim, names)
    graph = withhold(channel, _losses(sim, names))
    snapshots = [router_snapshot(sim, node) for node in names]

    # One Dijkstra per destination, reused by every node that routes to it.
    held = held_graphs(snapshots, graph)
    hops_to = {d: best_next_hops(g, d, LABEL_COST) for d, g in held.items()}
    onward = {d: costs_to(g, d, LABEL_COST) for d, g in held.items()}
    honest_hops_to = (
        {
            d: best_next_hops(g, d, LABEL_COST)
            for d, g in held_graphs(snapshots, channel).items()
        }
        if honest
        else {}
    )

    batches = []
    honest_labels = []
    for snapshot in snapshots:
        cost_via = costs_via(snapshot, graph, onward)
        batches.append(
            build_batch(
                snapshot,
                best_next_hop=_hops_from(snapshot.node, snapshot, hops_to),
                cost_via=cost_via,
            )
        )
        if honest:
            honest_labels.append(
                build_batch(
                    snapshot,
                    best_next_hop=_hops_from(snapshot.node, snapshot, honest_hops_to),
                    cost_via=cost_via,
                ).label
            )

    batch = concat(batches) if batches else empty()
    label = (
        np.concatenate(honest_labels).astype(np.int8)
        if honest_labels
        else batch.label.copy()
    )
    return AttackedRows(batch=batch, honest_label=label)


def _hops_from(
    node: str,
    snapshot: RouterSnapshot,
    hops_to: dict[str, dict[str, str | None]],
) -> dict[str, str | None]:
    """The oracle's next hop from `node` toward each originator it knows."""
    return {
        originator.originator: hops_to[originator.originator].get(node)
        for originator in snapshot.originators
        if originator.originator in hops_to
    }


@dataclasses.dataclass(frozen=True)
class Episode:
    """One scenario run's rows, and the seed that produced them.

    The seed travels with the batch because it names the shard: a resumed or
    parallelised sweep has to be able to tell which episodes it already has.
    """

    seed: int
    batch: FeatureBatch


def episode_rows(
    sim: Any,
    *,
    duration_s: float,
    interval_s: float,
    warmup_s: float = 0.0,
    nodes: Sequence[str] | None = None,
) -> FeatureBatch:
    """Run `sim` forward to `duration_s`, sampling labelled rows every
    `interval_s`, and return them as one batch.

    Both endpoints are sampled, so a 4 s episode at 1 s yields five instants.
    Time is stepped through `sim.env` rather than `Simulation.run` because
    `run` attaches a fresh recorder and a fresh sampling process on every
    call — harmless once, but a sweep calls it hundreds of times, and probe
    sampling is not what a generation run is paying for.

    `warmup_s` runs the clock forward unsampled. Before a mesh converges its
    routers hold no candidates and have not yet estimated their neighbors' OGM
    cadences, so those instants are mostly noise: rows the oracle can label but
    that teach the model about startup rather than about routing.
    """
    batches = [
        _sample_at(sim, t_s, nodes)
        for t_s in _instants(
            duration_s=duration_s, interval_s=interval_s, warmup_s=warmup_s
        )
    ]
    return concat(batches) if batches else empty()


def attacked_episode_rows(
    sim: Any,
    *,
    duration_s: float,
    interval_s: float,
    warmup_s: float = 0.0,
    nodes: Sequence[str] | None = None,
) -> AttackedRows:
    """`episode_rows`, sampled with `sample_attacked`: the same instants, each
    row paired with its honest-field label."""
    sampled = []
    for t_s in _instants(
        duration_s=duration_s, interval_s=interval_s, warmup_s=warmup_s
    ):
        _advance(sim, t_s)
        sampled.append(sample_attacked(sim, nodes))
    if not sampled:
        return AttackedRows(batch=empty(), honest_label=np.zeros(0, np.int8))
    return AttackedRows(
        batch=concat([s.batch for s in sampled]),
        honest_label=np.concatenate([s.honest_label for s in sampled]),
    )


def _instants(*, duration_s: float, interval_s: float, warmup_s: float) -> list[float]:
    """The sampled instants of an episode, in seconds, both ends included."""
    if interval_s <= 0:
        raise ValueError(f"interval_s must be positive, got {interval_s}")
    if warmup_s > duration_s:
        raise ValueError(
            f"warmup_s ({warmup_s}) is past the end of the episode "
            f"(duration_s {duration_s}); nothing would be sampled"
        )

    # Step count up front, from a fixed origin: accumulating `t += interval_s`
    # drifts, and a drift that lands two samples on the same instant would
    # duplicate rows rather than fail.
    steps = math.floor((duration_s - warmup_s) / interval_s + 1e-9)
    return [warmup_s + step * interval_s for step in range(int(steps) + 1)]


def episodes(
    build: Callable[[int], Any],
    *,
    count: int,
    seed: int,
    duration_s: float,
    interval_s: float,
    warmup_s: float = 0.0,
    nodes: Sequence[str] | None = None,
) -> Iterator[Episode]:
    """Sweep `count` episodes, building a fresh simulation per episode from
    consecutive seeds starting at `seed`.

    Fresh per episode, never reused: continuing one simulation would make the
    second episode a continuation of the first, correlating rows that the
    training split assumes are independent draws.

    Episodes are yielded as they finish, so a caller can write each shard
    before starting the next one and a long sweep can be interrupted without
    losing what it already produced.
    """
    if count <= 0:
        raise ValueError(f"count must be positive, got {count}")

    def stream() -> Iterator[Episode]:
        for offset in range(count):
            episode_seed = seed + offset
            yield Episode(
                seed=episode_seed,
                batch=episode_rows(
                    build(episode_seed),
                    duration_s=duration_s,
                    interval_s=interval_s,
                    warmup_s=warmup_s,
                    nodes=nodes,
                ),
            )

    return stream()


def _sample_at(sim: Any, t_s: float, nodes: Sequence[str] | None) -> FeatureBatch:
    """Advance `sim` to `t_s` (if it is not already past it) and sample."""
    _advance(sim, t_s)
    return sample_instant(sim, nodes)


def _advance(sim: Any, t_s: float) -> None:
    """Run `sim` forward to `t_s`, never backwards."""
    target_ms = t_s * 1000.0
    if target_ms > sim.env.now:
        sim.env.run(until=target_ms)
