"""Would another path metric stop the router bypassing a direct link
(wf-13uq)?

wf-u1k6 found that nearly all of the router's next-hop regret is one case: the
destination is a direct neighbour and the cheapest candidate, and the router
goes through a relay. Two changes were on the table for it: design 41 (scale a
path's TQ by how much of what we send its neighbour hears), and a product metric
(BATMAN IV multiplies TQs, so a hop costs a fraction of the path, not a fixed
10/255). Design 41 has been in the router since #502; the product was measured
and dropped (#430). This module re-ranks the rows `hop_choice.choices` already
prices under each, so they are compared on the same choices, against the same
average-delivery map.

A metric is a `Step`: what a path through a neighbour is worth, given the
neighbour's own best value toward the destination (`onward`), the router's
link quality to it, and the link's one-way delivery. `path_values` runs that
step to a fixed point over every link the routers held, which is what the
mesh's OGM flood converges to when nothing moves, so this is the pick each
metric makes in a **settled** mesh. It is not a simulation of the change: it
leaves out the transient after a link moves, and the traffic a different pick
would then attract.

The delivery a step is handed is the average-delivery map's, as the root of the
round trip (design 41 §3.3 counts echoes of our own OGMs). That is an
infinitely long, collision-free echo window, so it is the best that design
41's 16-emission ratio could read. `own_tq_picks` measures what that leaves
out: it keeps the TQs the router really held and changes only the echo ratio they
are scaled by: how old it is, and whether it is counted.

numpy only, like `hop_choice`.
"""

from __future__ import annotations

import heapq
import math
from collections.abc import Callable, Mapping, Sequence

import numpy as np

from .hop_choice import Choice
from .link_trend import LinkSeries
from .oracle import Edge

HOP_PENALTY = 10 / 255
"""What `BatmanEngine` takes off an advertised TQ for the hop
(`ogm.tq.saturating_sub(10)`), `/ 255`."""

Step = Callable[[float, float, float], float]
"""`(onward, quality, delivery) -> value`: a path through a neighbour,
given the neighbour's value toward the destination, the router's link
quality to it, and the link's one-way delivery. All `/ 255` or in 0..1.
Must not exceed `onward` and must not decrease as it grows, which is what
lets `path_values` settle each node once."""

CLAMP = "clamp"
"""`min(onward - 10/255, quality)`: the TQ the router stores for a path, and all
it ranked by until design 41 shipped."""

DESIGN_41 = "design 41"
"""`CLAMP` times the link's one-way delivery (design 41 §3.3): what the
router ranks by and advertises, if its echo ratio were perfect."""

BARE_PRODUCT = "bare product"
"""`onward x quality`: the product's composition with no hop factor, so
that composing by product and charging the hop can be told apart."""

PRODUCT = "product"
"""`onward x quality x (1 - 10/255)`: BATMAN IV's shape, on today's
signal-strength quality."""

PRODUCT_41 = "product + 41"
"""`PRODUCT` times the link's one-way delivery."""


def _clamp(onward: float, quality: float, delivery: float) -> float:
    return max(min(onward - HOP_PENALTY, quality), 0.0)


def _product(onward: float, quality: float, delivery: float) -> float:
    return onward * quality * (1 - HOP_PENALTY)


METRICS: Mapping[str, Step] = {
    CLAMP: _clamp,
    DESIGN_41: lambda o, q, d: _clamp(o, q, d) * d,
    BARE_PRODUCT: lambda o, q, d: o * q,
    PRODUCT: _product,
    PRODUCT_41: lambda o, q, d: _product(o, q, d) * d,
}
"""Each metric by name, in report order."""

Links = Mapping[Edge, tuple[float, float]]
"""`(node, neighbour) -> (quality, one-way delivery)` for each link a
router held."""


def path_values(links: Links, dest: str, step: Step) -> dict[str, float]:
    """Each node's best value toward `dest` under `step`, the destination's
    own being 1. A node with no path is absent.

    Best-first, like Dijkstra with the order reversed: a `Step` never
    raises a value, so the highest unsettled value is final when it is
    popped."""
    incoming: dict[str, list[tuple[str, float, float]]] = {}
    for (node, neighbour), (quality, delivery) in links.items():
        incoming.setdefault(neighbour, []).append((node, quality, delivery))
    values: dict[str, float] = {}
    heap = [(-1.0, dest)]
    while heap:
        negative, node = heapq.heappop(heap)
        if node in values:
            continue
        values[node] = -negative
        for prev, quality, delivery in incoming.get(node, ()):
            if prev not in values:
                heapq.heappush(heap, (-step(-negative, quality, delivery), prev))
    return values


def links_at(
    series: Sequence[LinkSeries], delivery: Mapping[Edge, np.ndarray], t: int
) -> dict[Edge, tuple[float, float]]:
    """Every link a router held a row for at second `t`, with its quality
    and the root of its round-trip delivery on the average-delivery map. A link
    with no reverse entry in `delivery` reads 0."""
    out = {}
    for s in series:
        quality = float(s.quality[t])
        if math.isnan(quality):
            continue
        forward = float(delivery[(s.node, s.neighbor)][t])
        back = delivery.get((s.neighbor, s.node))
        rt = forward * float(back[t]) if back is not None else 0.0
        out[(s.node, s.neighbor)] = (quality, math.sqrt(rt))
    return out


def metric_picks(
    rows: Sequence[Choice],
    series: Sequence[LinkSeries],
    delivery: Mapping[Edge, np.ndarray],
    metrics: Mapping[str, Step] = METRICS,
) -> dict[str, np.ndarray]:
    """Each metric's pick per row, as an index into the row's `neighbors`.

    The candidates are the row's own (the paths the router held), each
    valued by the metric's step over the link to it and its settled value
    toward the destination. A candidate with no link row or no path onward
    is never picked over one with both. Ties go to the first candidate, as
    in `hop_choice.picks`.
    """
    by_second: dict[int, dict[Edge, tuple[float, float]]] = {}
    cache: dict[tuple[int, str, str], dict[str, float]] = {}
    out: dict[str, list[int]] = {name: [] for name in metrics}
    for r in rows:
        if r.t_s not in by_second:
            by_second[r.t_s] = links_at(series, delivery, r.t_s)
        links = by_second[r.t_s]
        for name, step in metrics.items():
            key = (r.t_s, r.dest, name)
            if key not in cache:
                cache[key] = path_values(links, r.dest, step)
            values = cache[key]
            scores = [
                step(values[k], *links[(r.node, k)])
                if k in values and (r.node, k) in links
                else -math.inf
                for k in r.neighbors
            ]
            out[name].append(int(np.argmax(scores)))
    return {name: np.array(v, dtype=int) for name, v in out.items()}


def model_gap(
    rows: Sequence[Choice],
    series: Sequence[LinkSeries],
    delivery: Mapping[Edge, np.ndarray],
) -> tuple[np.ndarray, np.ndarray]:
    """How far the settled model sits from the router, signed and `/ 255`:
    for every candidate of every row, the TQ the model stores for it less the
    TQ the router held (`Choice.tq`). Returned as `(direct, relay)`:
    candidates that are the destination itself, then the rest. A candidate
    with no link row or no path onward under the model is left out.

    A relay advertises the value it ranks by, so the onward part settles under
    `DESIGN_41`. The stored TQ is that, clamped, before this node's own echo
    ratio scales it."""
    by_second: dict[int, dict[Edge, tuple[float, float]]] = {}
    cache: dict[tuple[int, str], dict[str, float]] = {}
    direct: list[float] = []
    relay: list[float] = []
    for r in rows:
        if r.t_s not in by_second:
            by_second[r.t_s] = links_at(series, delivery, r.t_s)
        links = by_second[r.t_s]
        key = (r.t_s, r.dest)
        if key not in cache:
            cache[key] = path_values(links, r.dest, METRICS[DESIGN_41])
        values = cache[key]
        for i, k in enumerate(r.neighbors):
            if k not in values or (r.node, k) not in links:
                continue
            gap = (_clamp(values[k], *links[(r.node, k)]) - float(r.tq[i])) * 255
            (direct if k == r.dest else relay).append(gap)
    return np.array(direct, dtype=float), np.array(relay, dtype=float)


OWN_TQ = "router's TQ"
"""The highest TQ the router held, with no echo ratio."""

OWN_TQ_NOW = "router's TQ, echo now"
"""The router's TQs, each scaled by the root of its link's round trip that
second: a perfect, instant echo ratio."""

OWN_TQ_COUNTED = "router's TQ, 16 echoes now"
"""`OWN_TQ_NOW` with the noise of counting and no age: the share of `ECHOES`
draws that came back, all at that second's round trip."""

OWN_TQ_AGED = "router's TQ, 24 s mean"
"""`OWN_TQ_NOW` with age and no counting: the round trip averaged over the last
`ECHO_WINDOW_S`."""

OWN_TQ_WINDOW = "router's TQ, echo window"
"""Both: the share of `ECHOES` draws that came back over the last
`ECHO_WINDOW_S`. It has the length and the count of the router's own window, but
it is not the router's window: see `own_tq_picks`."""

ECHOES = 16
"""How many of its own OGMs the router counts echoes of
(`batman::MAX_MISSED_ECHOES`)."""

ECHO_WINDOW_S = 24
"""How long `ECHOES` OGMs take on the default schedule: 24 s at the median, 22 to
26 s from the 10th to the 90th percentile, on eight `MOBILE` fields."""


def own_tq_picks(
    rows: Sequence[Choice],
    delivery: Mapping[Edge, np.ndarray],
    rng: np.random.Generator,
) -> dict[str, np.ndarray]:
    """The candidate each row's own TQs rank first, as `metric_picks` returns
    it, under `OWN_TQ`, `OWN_TQ_NOW`, `OWN_TQ_COUNTED`, `OWN_TQ_AGED` and
    `OWN_TQ_WINDOW`. Only the echo ratio differs between them, so the last four
    tell what its age costs from what its counting costs.

    `rng` draws the counted echoes afresh each second. The router's window
    keeps 15 of its 16 from one emission to the next, so this gives the right
    average over rows and not the right sequence for one link, and it cannot
    be expected to name the router's pick row by row. The router also puts
    late, looping and unfit paths last whatever their TQ, and settles a tie for
    the hop in use, neither of which is here."""
    now: dict[Edge, np.ndarray] = {}
    counted: dict[Edge, np.ndarray] = {}
    aged: dict[Edge, np.ndarray] = {}
    window: dict[Edge, np.ndarray] = {}
    for (a, b), p in delivery.items():
        trip = p * delivery[(b, a)]
        total = np.concatenate([[0.0], np.cumsum(trip)])
        end = np.arange(1, len(trip) + 1)
        start = np.maximum(end - ECHO_WINDOW_S, 0)
        mean = np.clip((total[end] - total[start]) / (end - start), 0.0, 1.0)
        now[(a, b)] = np.sqrt(trip)
        counted[(a, b)] = np.sqrt(rng.binomial(ECHOES, trip) / ECHOES)
        aged[(a, b)] = np.sqrt(mean)
        window[(a, b)] = np.sqrt(rng.binomial(ECHOES, mean) / ECHOES)

    def ranked(scale: Mapping[Edge, np.ndarray]) -> np.ndarray:
        return np.array(
            [
                int(np.argmax(r.tq * [scale[(r.node, k)][r.t_s] for k in r.neighbors]))
                for r in rows
            ],
            dtype=int,
        )

    return {
        OWN_TQ: np.array([int(np.argmax(r.tq)) for r in rows], dtype=int),
        OWN_TQ_NOW: ranked(now),
        OWN_TQ_COUNTED: ranked(counted),
        OWN_TQ_AGED: ranked(aged),
        OWN_TQ_WINDOW: ranked(window),
    }
