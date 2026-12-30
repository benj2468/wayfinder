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
in the oracle's units (the link's cost plus the onward optimum from the
neighbour), read off the average-delivery map. The cost is the caller's
choice of `oracle.LinkCost`: ETX by default, `oracle.delivery_cost` (`-ln p`)
for what a path delivers with no per-hop retransmission (wf-8vpj). A policy is scored by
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
from .oracle import Edge, LinkCost, costs_to, etx

ROUTER = "router"
"""The policy that picks what the router picked (`best_next_hop`)."""

PRESENT_TRUTH = "present truth"
"""The policy that picks the candidate cheapest now, by the average-delivery map: a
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
    recorded it (`last_tq`, before the echo ratio and keep-alives that its
    ranking also counts)."""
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
    """True cost to `dest` through each, at `t_s`, in the `LinkCost`
    `choices` was handed."""
    cost_ahead: np.ndarray
    """True cost to `dest` through each, at `t_s + horizon_s`."""
    features: np.ndarray
    """`[len(neighbors), len(link_trend.FEATURES)]`: each candidate link's
    forecast row at `t_s`."""
    delivery_now: np.ndarray
    """Each candidate link's average delivery at `t_s`, beside `quality`:
    what the link carries next to what the router reads of it."""


def _costs(
    delivery: Mapping[Edge, np.ndarray],
    t: int,
    dest: str,
    cache: dict[tuple[int, str], dict[str, float]],
    cost: LinkCost,
) -> dict[str, float]:
    key = (t, dest)
    if key not in cache:
        graph = {edge: float(p[t]) for edge, p in delivery.items()}
        cache[key] = costs_to(graph, dest, cost)
    return cache[key]


def _via(
    delivery: Mapping[Edge, np.ndarray],
    node: str,
    neighbors: Sequence[str],
    t: int,
    onward: Mapping[str, float],
    cost: LinkCost,
) -> np.ndarray:
    return np.array(
        [
            cost(float(delivery[(node, k)][t])) + onward.get(k, math.inf)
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
    cost: LinkCost = etx,
) -> list[Choice]:
    """The routes that offer a choice, each priced now and `horizon_s` ahead.

    A route is dropped when it has one candidate (nothing to choose), when
    any candidate's link has no `link_trend.windows` row at its second (the
    router held no link row then or `history_s` before, so there is nothing
    to forecast from), or when its second has no label `horizon_s` ahead.

    `delivery` maps each directed pair to its average delivery per whole
    second, the same map `LinkSeries.delivery` is cut from. A candidate's
    cost is its link's `cost` plus the oracle's onward optimum from it to
    the destination under the same cost, both read at the same second.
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
                    _costs(delivery, r.t_s, r.dest, cache, cost),
                    cost,
                ),
                cost_ahead=_via(
                    delivery,
                    r.node,
                    r.neighbors,
                    r.t_s + horizon_s,
                    _costs(delivery, r.t_s + horizon_s, r.dest, cache, cost),
                    cost,
                ),
                features=features,
                delivery_now=np.array(
                    [float(delivery[(r.node, k)][r.t_s]) for k in r.neighbors]
                ),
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
    """Mean cost the pick paid over the cheapest candidate ahead, over the
    rows that are not dead ends. NaN on no rows."""
    floor: float
    """Mean cost of the cheapest candidate ahead over the same rows: the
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


@dataclasses.dataclass(frozen=True)
class Bypasses:
    """Where the router's pick loses to the present truth (`bypasses`).

    A *miss* is a row where the router's pick costs more than a margin over
    the cheapest candidate now. A *bypass* is a miss whose cheapest candidate
    is the destination itself, a direct neighbour, and whose pick is a relay.
    The means run over the bypassed rows, so the router's reading of the two
    links sits beside what the links deliver."""

    rows: int
    """Rows with a route now through some candidate."""
    missed: int
    """Rows where the router's pick costs more than the margin over the
    cheapest candidate now."""
    bypassed: int
    """Misses where the cheapest candidate was the destination and the
    router picked a relay."""
    tq_higher: int
    """Bypasses where the router's path TQ through the relay read strictly
    higher than through the destination (the rest are ties: the router never
    picks a lower TQ)."""
    regret: float
    """The router's regret now, summed over every routed row."""
    bypass_regret: float
    """The part of `regret` in the bypassed rows."""
    quality_relay: float
    """Mean link quality `/ 255` the router read to the relay it picked."""
    quality_direct: float
    """Mean link quality `/ 255` the router read to the destination."""
    delivery_relay: float
    """Mean average delivery of the link to the relay it picked."""
    delivery_direct: float
    """Mean average delivery of the link to the destination."""

    @property
    def bypass_regret_share(self) -> float:
        """The bypassed rows' share of the router's whole regret now. NaN
        when the router has no regret."""
        return self.bypass_regret / self.regret if self.regret > 0 else math.nan


def bypasses(rows: Sequence[Choice], *, margin: float = 0.5) -> Bypasses:
    """Split the router's regret now by whether it bypassed a direct link.

    Regret here is against the cheapest candidate *now*, not ahead: it is
    the loss in reading the present, which `PRESENT_TRUTH` shows is nearly
    all of the router's loss ahead. Rows with no route now are left out.
    """
    total = 0.0
    missed = bypassed = higher = 0
    bypass_regret = 0.0
    q_relay, q_direct, d_relay, d_direct = [], [], [], []
    routed = 0
    for r in rows:
        best = int(np.argmin(r.cost_now))
        if math.isinf(r.cost_now[best]):
            continue
        routed += 1
        regret = float(r.cost_now[r.router] - r.cost_now[best])
        total += regret
        if regret <= margin:
            continue
        missed += 1
        if r.neighbors[best] != r.dest or r.neighbors[r.router] == r.dest:
            continue
        bypassed += 1
        bypass_regret += regret
        higher += int(r.tq[r.router] > r.tq[best])
        q_relay.append(r.quality[r.router])
        q_direct.append(r.quality[best])
        d_relay.append(r.delivery_now[r.router])
        d_direct.append(r.delivery_now[best])

    def mean(v: list[float]) -> float:
        return float(np.mean(v)) if v else math.nan

    return Bypasses(
        rows=routed,
        missed=missed,
        bypassed=bypassed,
        tq_higher=higher,
        regret=total,
        bypass_regret=bypass_regret,
        quality_relay=mean(q_relay),
        quality_direct=mean(q_direct),
        delivery_relay=mean(d_relay),
        delivery_direct=mean(d_direct),
    )


MISS_KINDS: tuple[str, ...] = (
    "bypass",
    "direct taken",
    "relay, first hop",
    "relay, onward",
)
"""Where a miss lies (`miss_kind`), in the order the report prints them
(wf-4n88). Every miss is exactly one of them:

- `bypass`: the destination is a candidate and the cheapest now, and the
  router went through a relay (`bypasses`).
- `direct taken`: the router sent straight to the destination while a relay
  was cheaper now.
- `relay, first hop` / `relay, onward`: both are relays, and the larger part
  of the regret is in the link to the router's pick, or in the path onward
  from it."""


def miss_kind(row: Choice, *, margin: float, cost: LinkCost) -> str | None:
    """Which of `MISS_KINDS` the router's pick in `row` is, or `None` when it
    is not a miss: within `margin` of the cheapest candidate now, or no
    candidate has a route now.

    `cost` must be the `LinkCost` `row` was priced in, since a relay's cost
    now is split into its link's `cost(delivery_now)` and the rest, the
    onward optimum. Ties between the two parts count as the first hop."""
    best = int(np.argmin(row.cost_now))
    if math.isinf(row.cost_now[best]):
        return None
    if row.cost_now[row.router] - row.cost_now[best] <= margin:
        return None
    picked, cheapest = row.neighbors[row.router], row.neighbors[best]
    if cheapest == row.dest:
        return "bypass"
    if picked == row.dest:
        return "direct taken"
    link_pick = cost(float(row.delivery_now[row.router]))
    if math.isinf(link_pick):
        return "relay, first hop"
    link_best = cost(float(row.delivery_now[best]))
    onward_pick = row.cost_now[row.router] - link_pick
    onward_best = row.cost_now[best] - link_best
    if link_pick - link_best >= onward_pick - onward_best:
        return "relay, first hop"
    return "relay, onward"


@dataclasses.dataclass(frozen=True)
class Miss:
    """One of the router's misses now (`misses`)."""

    kind: str
    """Where it lies: one of `MISS_KINDS`."""
    regret: float
    """What the pick costs now over the cheapest candidate, in the row's
    `LinkCost`. `inf` when the pick has no route now."""
    first_hop: float
    """The average delivery of the link to the router's pick, now."""
    best_first_hop: float
    """The average delivery of the link to the cheapest candidate now."""
    tq_higher: bool
    """Whether the router's path TQ through its pick read strictly higher than
    through the cheapest candidate. When it did not, the pick was a TQ tie."""
    age_s: int | None
    """Seconds since this pick was last within the margin of the best among
    the same candidates, judged on the average-delivery map: how long ago the world
    moved under it. Not when the router chose it, which may be later. `None`
    when it was a miss at every second looked back over (`looked_back_s`)."""
    looked_back_s: int
    """How many seconds the search for `age_s` covered: `max_age_s`, or
    fewer when the run had begun more recently than that."""
    max_age_s: int = 30
    """The look-back `misses` was asked for."""

    @property
    def standing(self) -> bool:
        """Whether the pick fit at none of a full `max_age_s` look-back. A
        miss that never fit but had less history than that (early in the run,
        while the mesh was still converging) is not standing: how long it has
        lasted is not measured."""
        return self.age_s is None and self.looked_back_s >= self.max_age_s


def misses(
    rows: Sequence[Choice],
    delivery: Mapping[Edge, np.ndarray],
    *,
    margin: float,
    cost: LinkCost,
    max_age_s: int = 30,
) -> list[Miss]:
    """Every row where the router's pick misses now, classified and dated.

    `delivery` and `cost` must be what `rows` were priced from (`choices`),
    since the age re-prices the row's candidates at each earlier second, the
    same way, back to `max_age_s` seconds or the run's first. A miss whose
    pick fit at some earlier second is the router lagging a world that moved
    (a transient). One that fit at none of a full `max_age_s` look-back is
    `Miss.standing`; one that never fit but had less history than that is
    neither."""
    cache: dict[tuple[int, str], dict[str, float]] = {}
    out = []
    for r in rows:
        kind = miss_kind(r, margin=margin, cost=cost)
        if kind is None:
            continue
        age = None
        looked = min(max_age_s, r.t_s)
        for k in range(1, looked + 1):
            t = r.t_s - k
            then = _via(
                delivery,
                r.node,
                r.neighbors,
                t,
                _costs(delivery, t, r.dest, cache, cost),
                cost,
            )
            low = then.min()
            if not math.isinf(low) and then[r.router] - low <= margin:
                age = k
                break
        best = int(np.argmin(r.cost_now))
        out.append(
            Miss(
                kind=kind,
                regret=float(r.cost_now[r.router] - r.cost_now[best]),
                first_hop=float(r.delivery_now[r.router]),
                best_first_hop=float(r.delivery_now[best]),
                tq_higher=bool(r.tq[r.router] > r.tq[best]),
                age_s=age,
                looked_back_s=looked,
                max_age_s=max_age_s,
            )
        )
    return out
