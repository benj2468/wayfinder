"""The privileged labeler.

The simulator knows things no router can: every node's true position and, from
the channel model, the true instantaneous delivery probability of every pair.
This module turns that into the answer key — the next hop a perfectly-informed
router would choose — which supervises a model that only ever sees the
router's own noisy, delayed view.

Cost is **expected transmission count** (ETX): the expected number of frames
that must be sent for one to arrive. It composes additively along a path,
which is what makes "best route" a shortest-path problem, and it captures the
case that motivates the whole project — that one reliable extra hop beats a
marginal direct link, a trade a hop-count-flavoured metric gets wrong.

ETX is the default because the training labels (`generate`) were built on
it. It assumes a lost frame is re-sent until it gets through, which the
mesh does not do, so `delivery_cost` (`-ln p`) is the cost that ranks paths
by what they deliver; `costs_to` and `best_next_hops` take either.

On an attacked field the channel is not the whole truth: a captured relay
drops data the channel would have delivered. `withhold` folds that into the
graph before the search, so the label never routes through a node that drops
what it is handed (see `generate.labelling_graph`).

Nothing here imports the simulator: the input is a plain edge -> probability
mapping, so the oracle is testable on hand-written graphs and reusable for any
future scenario source.
"""

from __future__ import annotations

import heapq
import math
from collections.abc import Callable, Mapping

Edge = tuple[str, str]
"""A directed `(from, to)` pair. Channels may be asymmetric, so direction is
significant even when the simulator's model happens to be symmetric."""


def etx(delivery_probability: float) -> float:
    """Expected transmissions for one success over a link that delivers
    `delivery_probability` of its frames.

    A dead link (`0.0`) costs `inf` rather than a large finite number, so it is
    excluded from paths outright instead of being chosen when every
    alternative is merely bad.
    """
    if delivery_probability <= 0.0:
        return math.inf
    return 1.0 / delivery_probability


def delivery_cost(delivery_probability: float) -> float:
    """`-ln p`: the additive cost whose sum along a path is minus the log of
    the share of frames the path delivers.

    Nothing on wayfinder's data path re-sends a lost frame per hop
    (`libs/batman`, `libs/wayfinder`, `wayfinder-driver-core`), so a path
    delivers the product of its hops' deliveries and the cheapest path under
    this cost is the one that delivers most. `etx` assumes a per-hop
    retransmission the mesh does not do, and charges every hop at least one
    whole transmission, so it over-prices an extra hop over strong links
    (wf-8vpj). A regret `r` in this cost means the pick delivers `exp(-r)`
    of what the best candidate delivers.

    A dead link costs `inf`, like `etx`.
    """
    if delivery_probability <= 0.0:
        return math.inf
    return -math.log(delivery_probability)


LinkCost = Callable[[float], float]
"""A link's additive cost from its delivery probability: `etx` or
`delivery_cost`. Must be non-negative, `inf` for a dead link, and must not
increase as delivery grows, which is what lets `costs_to` run Dijkstra."""


def withhold(
    graph: Mapping[Edge, float], loss: Mapping[str, float]
) -> dict[Edge, float]:
    """`graph` with every edge out of a node in `loss` scaled by the share of
    data that node forwards, `1 - loss[node]`.

    The channel tells only half the story on an attacked field: a captured
    relay (`wayfinder_sim.insider`) hears and is heard perfectly, and still
    drops data it is handed. What it loses happens as it transmits, so it
    prices its outgoing edges and nothing else. Its own originated data pays
    too, since the firmware cannot tell a relayed frame from its own.

    Returns a new mapping; `graph` is not modified. Raises `ValueError` for a
    loss outside `[0, 1]`.
    """
    for node, share in loss.items():
        if not 0.0 <= share <= 1.0:
            raise ValueError(f"loss[{node!r}]={share} is not in [0, 1]")
    return {
        (src, dst): probability * (1.0 - loss.get(src, 0.0))
        for (src, dst), probability in graph.items()
    }


def costs_to(
    graph: Mapping[Edge, float], dest: str, cost: LinkCost = etx
) -> dict[str, float]:
    """Minimum total `cost` (ETX by default) from every node to `dest`.

    Dijkstra over the graph with edges reversed — one pass yields every
    node's cost-to-destination, rather than a separate search per source.
    Unreachable nodes are absent from the result.
    """
    incoming: dict[str, list[tuple[str, float]]] = {}
    for (src, dst), probability in graph.items():
        edge_cost = cost(probability)
        if math.isinf(edge_cost):
            continue
        # Walking edges backwards from `dest`: to relax "who can reach `dst`",
        # we need the predecessors of `dst` and the forward cost they pay.
        incoming.setdefault(dst, []).append((src, edge_cost))

    best: dict[str, float] = {dest: 0.0}
    queue: list[tuple[float, str]] = [(0.0, dest)]
    while queue:
        cost_here, node = heapq.heappop(queue)
        if cost_here > best.get(node, math.inf):
            continue  # a shorter route to `node` was already finalized
        for predecessor, edge_cost in incoming.get(node, ()):
            candidate = cost_here + edge_cost
            if candidate < best.get(predecessor, math.inf):
                best[predecessor] = candidate
                heapq.heappush(queue, (candidate, predecessor))
    return best


def best_next_hops(
    graph: Mapping[Edge, float], dest: str, cost: LinkCost = etx
) -> dict[str, str | None]:
    """The optimal next hop toward `dest` for every node in `graph`, by
    minimum total `cost` (ETX by default).

    `None` where no route exists — and for `dest` itself, which has no next
    hop. Every node mentioned by any edge appears in the result, so a caller
    can tell "unreachable" apart from "not in the topology".
    """
    costs = costs_to(graph, dest, cost)

    nodes = {dest}
    outgoing: dict[str, list[tuple[str, float]]] = {}
    for (src, dst), probability in graph.items():
        nodes.update((src, dst))
        edge_cost = cost(probability)
        if not math.isinf(edge_cost):
            outgoing.setdefault(src, []).append((dst, edge_cost))

    hops: dict[str, str | None] = {}
    for node in nodes:
        if node == dest:
            hops[node] = None
            continue
        best_hop: str | None = None
        best_cost = math.inf
        # Ties resolve to the lexicographically smaller neighbor so a label is
        # a deterministic function of the graph — otherwise dict iteration
        # order would make a dataset unreproducible across runs.
        for neighbor, edge_cost in sorted(outgoing.get(node, ())):
            total = edge_cost + costs.get(neighbor, math.inf)
            if total < best_cost:
                best_cost, best_hop = total, neighbor
        hops[node] = best_hop
    return hops
