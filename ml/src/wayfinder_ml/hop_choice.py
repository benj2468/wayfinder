"""Does a link forecast change the next hop (wf-u1k6)?

wf-w4ct found that a neighbour's position cuts the 5 s link-forecast error by
a quarter on fast-moving fields. A forecast error is not a delivery, though:
a forecast can get closer and still leave every node picking the next hop it
picked anyway. Before anyone proposes carrying position on the wire, this
module measures the step between the two: rank each node's candidate next
hops with a forecast in place of the router's present reading, and see how
often the pick changes and what the change is worth.

A row is one `Choice`: one node's candidates toward one destination at one
second, where the router held more than one path and a link row for every
candidate. Each candidate carries its true cost now and `horizon_s` ahead,
in the oracle's units (`oracle.etx` of the link plus the onward optimum from
the neighbour), read off the noiseless delivery map. A policy is scored by
its regret ahead: what its pick costs over the best candidate's cost, which is
what the data it sends next would pay.

The policies are the router's own pick, the present truth (the candidate
cheapest now, which is the best any reactive metric could do), and one per
forecaster. A forecaster ranks by `reclamp`: the router's path TQ with the
local link's share replaced by the forecast. Everything else about the path
stays the router's own view, so the comparison changes one thing.

numpy only, like `link_trend`. `hop_choice_baseline` is the half that drives
the simulator.
"""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Mapping, Sequence
from typing import Protocol

import numpy as np

from .link_trend import LinkSeries, windows
from .oracle import Edge, costs_to, etx

ROUTER = "router"
"""The policy that picks what the router picked (`best_next_hop`)."""

PRESENT_TRUTH = "present truth"
"""The policy that picks the candidate cheapest now, by the noiseless map: a
perfect reading of the present, which no reactive metric can beat."""


class Forecaster(Protocol):
    """What a policy needs of a forecaster: `link_trend.BinnedForecaster`, or
    anything with the same `predict`."""

    def predict(self, features: np.ndarray) -> np.ndarray:
        """The forecast delivery for each `link_trend.FEATURES` row."""
        ...


@dataclasses.dataclass(frozen=True)
class Route:
    """What one node's router held toward one destination at one second."""

    t_s: int
    """The whole second the router was read at."""
    node: str
    """The node whose router this is."""
    dest: str
    """The originator the paths lead to."""
    neighbors: tuple[str, ...]
    """Each candidate next hop, sorted, once each."""
    tq: tuple[float, ...]
    """The path TQ through each of `neighbors`, `/ 255`, as the router last
    recorded it (`last_tq`, before any keep-alive overlay)."""
    router: str
    """The router's own next hop, one of `neighbors`."""


@dataclasses.dataclass(frozen=True)
class Choice:
    """A `Route` with a choice in it, ready to score (`choices`). Arrays run
    over `neighbors`, in order."""

    t_s: int
    """The second the router was read at."""
    node: str
    """The choosing node."""
    dest: str
    """The destination."""
    neighbors: tuple[str, ...]
    """The candidates."""
    tq: np.ndarray
    """The router's path TQ through each, `/ 255`."""
    quality: np.ndarray
    """The router's link quality to each, `/ 255`."""
    router: int
    """The index of the router's own pick."""
    cost_now: np.ndarray
    """True ETX to `dest` through each, at `t_s`."""
    cost_ahead: np.ndarray
    """True ETX to `dest` through each, at `t_s + horizon_s`."""
    features: np.ndarray
    """`[len(neighbors), len(link_trend.FEATURES)]`: each candidate link's
    forecast row at `t_s`."""


def _costs(
    delivery: Mapping[Edge, np.ndarray],
    t: int,
    dest: str,
    cache: dict[tuple[int, str], dict[str, float]],
) -> dict[str, float]:
    key = (t, dest)
    if key not in cache:
        graph = {edge: float(p[t]) for edge, p in delivery.items()}
        cache[key] = costs_to(graph, dest)
    return cache[key]


def _via(
    delivery: Mapping[Edge, np.ndarray],
    node: str,
    neighbors: Sequence[str],
    t: int,
    onward: Mapping[str, float],
) -> np.ndarray:
    return np.array(
        [
            etx(float(delivery[(node, k)][t])) + onward.get(k, math.inf)
            if (node, k) in delivery
            else math.inf
            for k in neighbors
        ]
    )


def choices(
    routes: Sequence[Route],
    series: Sequence[LinkSeries],
    delivery: Mapping[Edge, np.ndarray],
    *,
    horizon_s: int,
    history_s: int,
    warmup_s: int = 0,
) -> list[Choice]:
    """The routes that offer a choice, each priced now and `horizon_s` ahead.

    A route is dropped when it has one candidate (nothing to choose), when
    any candidate's link has no `link_trend.windows` row at its second (the
    router held no link row then or `history_s` before, so there is nothing
    to forecast from), or when its second has no label `horizon_s` ahead.

    `delivery` maps each directed pair to its noiseless delivery per whole
    second, the same map `LinkSeries.delivery` is cut from. A candidate's
    cost is its link's `etx` plus the oracle's onward optimum from it to the
    destination, both read at the same second.
    """
    rows: dict[tuple[str, str], dict[int, np.ndarray]] = {}
    for s in series:
        w = windows(s, horizon_s=horizon_s, history_s=history_s, warmup_s=warmup_s)
        rows[(s.node, s.neighbor)] = dict(zip(w.t_s.tolist(), w.features))

    cache: dict[tuple[int, str], dict[str, float]] = {}
    out = []
    for r in routes:
        if len(r.neighbors) < 2:
            continue
        held = [rows.get((r.node, k), {}).get(r.t_s) for k in r.neighbors]
        present = [f for f in held if f is not None]
        if len(present) < len(held):
            continue
        features = np.stack(present)
        out.append(
            Choice(
                t_s=r.t_s,
                node=r.node,
                dest=r.dest,
                neighbors=r.neighbors,
                tq=np.asarray(r.tq, dtype=float),
                quality=features[:, 0].copy(),
                router=r.neighbors.index(r.router),
                cost_now=_via(
                    delivery,
                    r.node,
                    r.neighbors,
                    r.t_s,
                    _costs(delivery, r.t_s, r.dest, cache),
                ),
                cost_ahead=_via(
                    delivery,
                    r.node,
                    r.neighbors,
                    r.t_s + horizon_s,
                    _costs(delivery, r.t_s + horizon_s, r.dest, cache),
                ),
                features=features,
            )
        )
    return out


def reclamp(tq: np.ndarray, quality: np.ndarray, forecast: np.ndarray) -> np.ndarray:
    """Each path's TQ with the forecast in place of the local link's clamp.

    The router caps a path's TQ at its link quality to the neighbour
    (`CentralRouter`'s clamp), so `tq = min(onward, quality)`. Where the cap
    binds (`tq >= quality`), the onward path is at least as good as the link
    and the forecast stands in for the whole path; where it does not, the
    onward path limits it and the forecast can only lower it. On a path whose
    onward share is unknown the first case is the optimistic reading, which
    gives a forecast its best chance to change the pick.
    """
    return np.where(tq >= quality, forecast, np.minimum(tq, forecast))


def picks(
    rows: Sequence[Choice], forecasters: Mapping[str, Forecaster]
) -> dict[str, np.ndarray]:
    """Each policy's pick per row, as an index into the row's `neighbors`:
    `ROUTER`, `PRESENT_TRUTH`, then each forecaster by name.

    Ties go to the first candidate, i.e. the lexicographically smallest, so a
    pick is a function of the row.
    """
    out = {
        ROUTER: np.array([r.router for r in rows], dtype=int),
        PRESENT_TRUTH: np.array([int(np.argmin(r.cost_now)) for r in rows], dtype=int),
    }
    for name, f in forecasters.items():
        out[name] = np.array(
            [
                int(np.argmax(reclamp(r.tq, r.quality, f.predict(r.features))))
                for r in rows
            ],
            dtype=int,
        )
    return out


@dataclasses.dataclass(frozen=True)
class PolicyScore:
    """How one policy's picks fared `horizon_s` ahead (`summarise`)."""

    rows: int
    """Rows with a route ahead through some candidate."""
    best: int
    """Rows where the pick was the cheapest candidate ahead."""
    dead_ends: int
    """Rows where the pick had no route ahead while another candidate did.
    Counted apart, since an infinite regret would swallow the mean."""
    regret: float
    """Mean ETX the pick cost over the cheapest candidate ahead, over the
    rows that are not dead ends. NaN on no rows."""
    floor: float
    """Mean ETX of the cheapest candidate ahead over the same rows: the
    scale `regret` is read against. NaN on no rows."""


def summarise(rows: Sequence[Choice], chosen: np.ndarray) -> PolicyScore:
    """Score `chosen` (one index per row) against each row's cheapest
    candidate `horizon_s` ahead. A row with no route ahead through any
    candidate is left out: no pick could have delivered."""
    return score_costs(*picked_costs(rows, chosen))


def picked_costs(
    rows: Sequence[Choice], chosen: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    """What each row's pick costs ahead, and its cheapest candidate's cost
    ahead: all `score_costs` needs, so a caller scoring many episodes can
    drop the rows as it goes."""
    picked = np.array([r.cost_ahead[i] for r, i in zip(rows, chosen)], dtype=float)
    floor = np.array([r.cost_ahead.min() for r in rows], dtype=float)
    return picked, floor


def score_costs(picked: np.ndarray, floor: np.ndarray) -> PolicyScore:
    """`summarise`, from `picked_costs`' arrays."""
    routed = ~np.isinf(floor)
    picked, floor = picked[routed], floor[routed]
    dead = np.isinf(picked)
    regret = picked[~dead] - floor[~dead]
    return PolicyScore(
        rows=int(routed.sum()),
        best=int((regret == 0).sum()),
        dead_ends=int(dead.sum()),
        regret=float(regret.mean()) if len(regret) else math.nan,
        floor=float(floor[~dead].mean()) if len(regret) else math.nan,
    )
