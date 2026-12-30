"""Does a link forecast change the next hop (wf-u1k6)? Drive drawn fields and
report how often each forecast moves a router's pick, and what that is worth.

    uv run python -m wayfinder_ml.hop_choice_baseline \\
        --train-seeds 0:30 --test-seeds 30:50 --horizons 5,15

Each seed is one `draw_field` episode over `link_trend_baseline.MOBILE`
unless `--ranges default`, read once per simulated second
(`link_trend_baseline.collect`). The forecasters are fitted on the training
seeds' links, exactly as in `link_trend_baseline`, and then rank the
candidate next hops on the held-out seeds (`hop_choice.choices`). The routing
itself is untouched: each policy is scored on the same routes, against the
average-delivery map, so this measures the pick a forecast would make and
not the traffic it would then attract. `hop_choice` holds the numpy-only half.

The fourth table re-ranks the same rows under each `path_metric` metric
(wf-13uq): which change to the router's path metric stops it bypassing a
direct link. It also ranks them by the router's own TQs, with an echo ratio that
is perfect, counted, old, or both (`path_metric.own_tq_picks`). The sixth splits every one of the router's misses by kind and
by how long ago its pick last fit (`hop_choice.misses`, wf-4n88): which part
of the router's loss is lag behind a moving field and which is standing.

Costs are `-ln p` (`oracle.delivery_cost`) unless `--cost etx`: nothing on
the mesh's data path re-sends a lost frame per hop, so a path delivers the
product of its hops' deliveries and `-ln p` is the cost that ranks paths by
it (wf-8vpj). A regret `r` means the pick delivers `exp(-r)` of what the
best candidate delivers. ETX stays for reproducing the tables measured in
it before wf-8vpj.
"""

from __future__ import annotations

import argparse
import dataclasses
import math
from collections.abc import Iterable, Iterator, Sequence

import numpy as np
from wayfinder_sim.randomise import FieldDraw, FieldRanges, draw_field

from . import hop_choice, link_trend, path_metric
from .features import RouterSnapshot
from .hop_choice import Route
from .link_trend import LinkSeries
from .link_trend_baseline import (
    CONSUMER_GNSS,
    DURATION_S,
    HISTORY_S,
    MOBILE,
    WARMUP_S,
    Gnss,
    _seeds,
    collect,
)
from .oracle import Edge, LinkCost, delivery_cost, etx

POLICIES: tuple[str, ...] = ("quality", "quality + trend", "quality + loss ahead")
"""The forecasters that rank candidates, by their `link_trend` names:
the reactive control, history, and geometry. Each differs from the control
by its extra column alone."""

REACTIVE = "quality"
"""The forecaster every other policy's change is counted against."""


@dataclasses.dataclass(frozen=True)
class Cost:
    """A unit to score choices in (`COSTS`)."""

    link: LinkCost
    """What a link costs, from its delivery."""
    unit: str
    """The unit's name in the report's headers."""
    margin: float
    """How far over the cheapest candidate now a pick must cost to count as
    a miss (`hop_choice.bypasses`)."""


COSTS: dict[str, Cost] = {
    "delivery": Cost(link=delivery_cost, unit="-ln p", margin=-math.log(0.95)),
    "etx": Cost(link=etx, unit="ETX", margin=0.5),
}
"""The units `report` scores in, by `--cost` name. Under `-ln p` a miss is a
pick delivering under 95% of what the best candidate delivers; under ETX it
is the 0.5 ETX the tables before wf-8vpj used."""

DEFAULT_COST = "delivery"
"""`-ln p`: what a path delivers with no per-hop retransmission (wf-8vpj)."""

HORIZONS_S = (5, 15)
"""wf-w4ct's horizons where geometry helped. At 30 s its gain was 7%."""


@dataclasses.dataclass(frozen=True)
class Episode:
    """One field's run: what `hop_choice.choices` needs."""

    series: list[LinkSeries]
    """Every directed link any router held (`collect`)."""
    routes: list[Route]
    """Every router's paths toward every originator it held, per second."""
    delivery: dict[Edge, np.ndarray]
    """Each directed pair's average delivery per whole second."""


def _routes(t: int, snap: RouterSnapshot) -> list[Route]:
    out = []
    for o in snap.originators:
        tq: dict[str, int] = {}
        for p in o.paths:
            tq[p.neighbor] = max(tq.get(p.neighbor, 0), p.last_tq)
        if o.best_next_hop is None or o.best_next_hop not in tq:
            continue
        neighbors = tuple(sorted(tq))
        out.append(
            Route(
                t_s=t,
                node=snap.node,
                dest=o.originator,
                neighbors=neighbors,
                tq=tuple(tq[k] / 255 for k in neighbors),
                router=o.best_next_hop,
            )
        )
    return out


def run(
    field: FieldDraw, *, duration_s: int = DURATION_S, gnss: Gnss = CONSUMER_GNSS
) -> Episode:
    """Run `field` for `duration_s` seconds, recording each router's links,
    its routes with a next hop, and the field's average-delivery map."""
    routes: list[Route] = []
    series = collect(
        field,
        duration_s=duration_s,
        gnss=gnss,
        observe=lambda t, snap: routes.extend(_routes(t, snap)),
    )
    seconds = range(duration_s + 1)
    delivery = {
        (a, b): np.array([field.average_delivery(a, b, t) for t in seconds])
        for a in field.names
        for b in field.names
        if a != b
    }
    return Episode(series=series, routes=routes, delivery=delivery)


def _fit(
    train: Sequence[LinkSeries], *, horizon_s: int, history_s: int, warmup_s: int
) -> dict[str, link_trend.BinnedForecaster]:
    rows = link_trend.concat(
        [
            link_trend.windows(
                s, horizon_s=horizon_s, history_s=history_s, warmup_s=warmup_s
            )
            for s in train
        ]
    )
    known = {**link_trend.FORECASTERS, **link_trend.GEOMETRY_FORECASTERS}
    return {
        name: link_trend.BinnedForecaster.fit(
            rows.features, rows.target, columns=known[name][0], bins=known[name][1]
        )
        for name in POLICIES
    }


def report(
    train: Sequence[LinkSeries],
    test: Iterable[Episode],
    *,
    horizons_s: Sequence[int] = HORIZONS_S,
    history_s: int = HISTORY_S,
    warmup_s: int = 0,
    cost: str = DEFAULT_COST,
) -> str:
    """Six Markdown tables, in the unit `COSTS[cost]`, from forecasters fitted on `train`'s links and
    scored on `test`'s choices. `test` is read once, an episode at a time, so
    it may be a generator: only each row's costs are kept.

    The first table scores each policy at each horizon; `vs quality` is the
    share of rows where its pick differs from the reactive forecaster's. The
    second takes only the rows where a forecaster and `quality` pick
    differently and scores both there: the rows where the extra column is
    all that changed the pick. The third splits the router's misses now by
    whether it bypassed the destination (`hop_choice.bypasses`), at the
    first horizon's rows. The fourth re-ranks those same rows under each
    `path_metric` metric and under the router's own TQs
    (`path_metric.own_tq_picks`), and splits each one's misses the same way.
    The fifth is how far the settled model of the shipped metric sits from the
    router's own TQs, signed, for direct and relay candidates. The sixth splits the
    router's misses at the first horizon's rows by kind and age
    (`_miss_table`)."""
    unit = COSTS[cost]
    fitted = {
        h: _fit(train, horizon_s=h, history_s=history_s, warmup_s=warmup_s)
        for h in horizons_s
    }
    # Per horizon, per policy: the pick's cost ahead, its index, and the
    # row's cheapest cost ahead, one array per episode.
    picked: dict[int, dict[str, list[np.ndarray]]] = {h: {} for h in horizons_s}
    index: dict[int, dict[str, list[np.ndarray]]] = {h: {} for h in horizons_s}
    floor: dict[int, list[np.ndarray]] = {h: [] for h in horizons_s}
    # The router's misses now, at the first horizon's rows (the present does
    # not depend on the horizon; only the last few seconds' rows do).
    missed: list[hop_choice.Bypasses] = []
    # The same, per path metric, and how many of its picks match the router's.
    by_metric: dict[str, list[hop_choice.Bypasses]] = {
        n: []
        for n in (
            *path_metric.METRICS,
            path_metric.OWN_TQ,
            path_metric.OWN_TQ_NOW,
            path_metric.OWN_TQ_COUNTED,
            path_metric.OWN_TQ_AGED,
            path_metric.OWN_TQ_WINDOW,
        )
    }
    agree: dict[str, int] = dict.fromkeys(by_metric, 0)
    rng = np.random.default_rng(0)
    scored = 0
    # How far the settled model's TQ sits from the router's own, by candidate.
    gaps: list[tuple[np.ndarray, np.ndarray]] = []
    # Every miss of the router's, classified and dated (wf-4n88).
    kinds: list[hop_choice.Miss] = []
    for e in test:
        for h in horizons_s:
            rows = hop_choice.choices(
                e.routes,
                e.series,
                e.delivery,
                horizon_s=h,
                history_s=history_s,
                warmup_s=warmup_s,
                cost=unit.link,
            )
            floor[h].append(np.array([r.cost_ahead.min() for r in rows], dtype=float))
            if h == horizons_s[0]:
                missed.append(hop_choice.bypasses(rows, margin=unit.margin))
                kinds.extend(
                    hop_choice.misses(
                        rows,
                        e.delivery,
                        margin=unit.margin,
                        cost=unit.link,
                        max_age_s=AGE_BINS_S[-1][1],
                    )
                )
                scored += len(rows)
                gaps.append(path_metric.model_gap(rows, e.series, e.delivery))
                ranked = path_metric.metric_picks(rows, e.series, e.delivery)
                ranked |= path_metric.own_tq_picks(rows, e.delivery, rng)
                for name, pick in ranked.items():
                    agree[name] += sum(int(r.router == i) for r, i in zip(rows, pick))
                    by_metric[name].append(
                        hop_choice.bypasses(
                            [
                                dataclasses.replace(r, router=int(i))
                                for r, i in zip(rows, pick)
                            ],
                            margin=unit.margin,
                        )
                    )
            for name, pick in hop_choice.picks(rows, fitted[h]).items():
                cost, _ = hop_choice.picked_costs(rows, pick)
                picked[h].setdefault(name, []).append(cost)
                index[h].setdefault(name, []).append(pick)

    policy = [
        (
            f"| horizon s | policy | choices | best ahead | regret {unit.unit} "
            f"| best {unit.unit} "
            "| dead ends | vs router | vs quality |"
        ),
        "|---|---|---|---|---|---|---|---|---|",
    ]
    changed = [
        (
            "| horizon s | forecaster | changed rows | regret, quality "
            "| regret, forecaster | best, quality | best, forecaster |"
        ),
        "|---|---|---|---|---|---|---|",
    ]
    for h in horizons_s:
        low = np.concatenate(floor[h]) if floor[h] else np.zeros(0)
        cost = {n: np.concatenate(v) for n, v in picked[h].items()}
        pick = {n: np.concatenate(v) for n, v in index[h].items()}
        for name in cost:
            s = hop_choice.score_costs(cost[name], low)
            policy.append(
                f"| {h} | {name} | {s.rows} | {_share(s.best, s.rows)} "
                f"| {s.regret:.4f} | {s.floor:.3f} | {s.dead_ends} "
                f"| {_share(int((pick[name] != pick[hop_choice.ROUTER]).sum()), len(low))} "
                f"| {_share(int((pick[name] != pick[REACTIVE]).sum()), len(low))} |"
            )
        for name in POLICIES:
            if name == REACTIVE or name not in pick:
                continue
            moved = pick[name] != pick[REACTIVE]
            a = hop_choice.score_costs(cost[REACTIVE][moved], low[moved])
            b = hop_choice.score_costs(cost[name][moved], low[moved])
            changed.append(
                f"| {h} | {name} | {int(moved.sum())} | {a.regret:.4f} "
                f"| {b.regret:.4f} | {_share(a.best, a.rows)} "
                f"| {_share(b.best, b.rows)} |"
            )
    return (
        "\n".join(policy)
        + "\n\n"
        + "\n".join(changed)
        + "\n\n"
        + _bypass_table(missed)
        + "\n\n"
        + _metric_table(missed, by_metric, agree, scored, unit.unit)
        + "\n\n"
        + _gap_table(gaps)
        + "\n\n"
        + _miss_table(kinds)
    )


def _bypass_table(parts: Sequence[hop_choice.Bypasses]) -> str:
    """The router's misses now (more than the cost's margin over the
    cheapest candidate), split by whether it bypassed the destination, pooled over
    episodes: the bypassed rows' counts summed and their means weighted by
    each episode's bypasses."""
    rows = sum(p.rows for p in parts)
    missed = sum(p.missed for p in parts)
    bypassed = sum(p.bypassed for p in parts)
    higher = sum(p.tq_higher for p in parts)

    def pooled(field: str) -> float:
        w = [(p.bypassed, getattr(p, field)) for p in parts if p.bypassed]
        n = sum(k for k, _ in w)
        return sum(k * v for k, v in w) / n if n else math.nan

    regret = sum(p.regret for p in parts)
    share = sum(p.bypass_regret for p in parts) / regret if regret > 0 else math.nan
    return "\n".join(
        [
            (
                "| choices | missed | bypassed | of regret | TQ higher | quality, relay "
                "| quality, direct | delivery, relay | delivery, direct |"
            ),
            "|---|---|---|---|---|---|---|---|---|",
            (
                f"| {rows} | {_share(missed, rows)} | {_share(bypassed, missed)} "
                f"| {share:.1%} "
                f"| {_share(higher, bypassed)} | {pooled('quality_relay'):.3f} "
                f"| {pooled('quality_direct'):.3f} | {pooled('delivery_relay'):.3f} "
                f"| {pooled('delivery_direct'):.3f} |"
            ),
        ]
    )


def _metric_table(
    router: Sequence[hop_choice.Bypasses],
    by_metric: dict[str, list[hop_choice.Bypasses]],
    agree: dict[str, int],
    scored: int,
    unit: str,
) -> str:
    """One row for the router and one per path metric, over the same rows:
    how often the metric picks what the router picked (of all `scored` rows,
    routed now or not), its mean regret now
    in `unit`, its misses (more than the cost's margin over the cheapest
    candidate now), and the share of those that bypass the destination."""
    lines = [
        (
            f"| metric | agrees with router | regret now {unit} | missed "
            "| bypassed, of missed |"
        ),
        "|---|---|---|---|---|",
    ]
    for name, parts in [("router", list(router)), *by_metric.items()]:
        rows = sum(p.rows for p in parts)
        missed = sum(p.missed for p in parts)
        regret = sum(p.regret for p in parts)
        same = _share(agree[name], scored) if name in agree else "100.0%"
        lines.append(
            f"| {name} | {same} "
            f"| {regret / rows if rows else math.nan:.4f} "
            f"| {_share(missed, rows)} "
            f"| {_share(sum(p.bypassed for p in parts), missed)} |"
        )
    return "\n".join(lines)


def _gap_table(parts: Sequence[tuple[np.ndarray, np.ndarray]]) -> str:
    """The settled model's TQ less the router's own for the same candidate,
    `/ 255`, signed (`path_metric.model_gap`): its quantiles for candidates
    that are the destination itself and for relays. A positive median means
    the model values that kind of candidate higher than the router did."""
    lines = [
        "| model − router TQ /255 | p10 | p25 | median | p75 | p90 | n |",
        "|---|---|---|---|---|---|---|",
    ]
    for label, idx in (("direct", 0), ("relay", 1)):
        values = np.concatenate([p[idx] for p in parts]) if parts else np.array([])
        if values.size:
            q = np.percentile(values, [10, 25, 50, 75, 90])
            cells = " | ".join(f"{v:+.1f}" for v in q)
        else:
            cells = " | ".join(["n/a"] * 5)
        lines.append(f"| {label} | {cells} | {values.size} |")
    return "\n".join(lines)


AGE_BINS_S: tuple[tuple[int, int], ...] = ((1, 5), (6, 15), (16, 30))
"""The `_miss_table` columns a miss's `age_s` falls in, inclusive. Their top
must not exceed `hop_choice.misses`' `max_age_s`: an older miss is
`standing`."""

WEAK_FIRST_HOP = 0.95
"""A first hop delivering under this is marginal: the band wf-227's missed
OGMs leave a path ranked on."""

DEAD_FIRST_HOP = 0.10
"""A first hop delivering under this is all but dead: wf-166's frozen TQ on
a relay that has gone."""


def _miss_table(parts: Sequence[hop_choice.Miss]) -> str:
    """One row per `hop_choice.MISS_KINDS` and one for all misses: each kind's
    share of the misses and of their regret, then within the kind the share
    by age (`AGE_BINS_S`, then `Miss.standing`, then a miss that never fit
    but whose look-back the run's start cut short), by the average delivery of the
    link to the router's pick, by whether the cheapest candidate's own first
    hop is strong while the pick's is not (`WEAK_FIRST_HOP`: wf-227's shape),
    and with the router's TQ through its pick strictly higher than through
    the best. A pick with no route now has an
    infinite regret, which is left out of the regret shares (its count is
    still in the rest)."""
    bins = [f"{lo}–{hi} s" for lo, hi in AGE_BINS_S]
    top = AGE_BINS_S[-1][1]
    lines = [
        "| kind | of missed | of regret | "
        + " | ".join(bins)
        + f" | standing ≥ {top} s | unfit, < {top} s back "
        f"| first hop < {DEAD_FIRST_HOP:.2f} "
        f"| first hop {DEAD_FIRST_HOP:.2f}–{WEAK_FIRST_HOP:.2f} "
        "| weak over strong | TQ higher |",
        "|---" * (9 + len(bins)) + "|",
    ]

    def finite(ms: Sequence[hop_choice.Miss]) -> float:
        return sum(m.regret for m in ms if not math.isinf(m.regret))

    total = finite(parts)
    for label, ms in [
        *((k, [m for m in parts if m.kind == k]) for k in hop_choice.MISS_KINDS),
        ("all misses", list(parts)),
    ]:
        n = len(ms)
        aged = [
            _share(sum(1 for m in ms if m.age_s is not None and lo <= m.age_s <= hi), n)
            for lo, hi in AGE_BINS_S
        ]
        regret = f"{finite(ms) / total:.1%}" if total > 0 else "n/a"
        lines.append(
            f"| {label} | {_share(n, len(parts))} | {regret} | "
            + " | ".join(aged)
            + f" | {_share(sum(1 for m in ms if m.standing), n)} "
            f"| {_share(sum(1 for m in ms if m.age_s is None and not m.standing), n)} "
            f"| {_share(sum(1 for m in ms if m.first_hop < DEAD_FIRST_HOP), n)} "
            f"| {_share(sum(1 for m in ms if DEAD_FIRST_HOP <= m.first_hop < WEAK_FIRST_HOP), n)} "
            f"| {_share(sum(1 for m in ms if m.first_hop < WEAK_FIRST_HOP <= m.best_first_hop), n)} "
            f"| {_share(sum(1 for m in ms if m.tq_higher), n)} |"
        )
    return "\n".join(lines)


def _share(part: int, whole: int) -> str:
    return f"{part / whole:.1%}" if whole else "n/a"


def main(argv: Sequence[str] | None = None) -> None:
    """Command-line entry point; see the module docstring."""
    parser = argparse.ArgumentParser(
        description="Report whether a link forecast changes the next hop."
    )
    parser.add_argument("--train-seeds", type=_seeds, default=_seeds("0:30"))
    parser.add_argument("--test-seeds", type=_seeds, default=_seeds("30:50"))
    parser.add_argument(
        "--horizons",
        type=lambda s: tuple(int(x) for x in s.split(",")),
        default=HORIZONS_S,
    )
    parser.add_argument("--history", type=int, default=HISTORY_S)
    parser.add_argument("--duration", type=int, default=DURATION_S)
    parser.add_argument("--ranges", choices=("mobile", "default"), default="mobile")
    parser.add_argument(
        "--cost",
        choices=tuple(COSTS),
        default=DEFAULT_COST,
        help="score in -ln p (delivery, the default) or in ETX",
    )
    parser.add_argument(
        "--steepness",
        type=float,
        help="pin every field's delivery waterfall to this width (1/dB)",
    )
    args = parser.parse_args(argv)

    overlap = set(args.train_seeds) & set(args.test_seeds)
    if overlap:
        parser.error(f"train and test seeds overlap: {sorted(overlap)}")
    ranges = MOBILE if args.ranges == "mobile" else FieldRanges()
    if args.steepness is not None:
        ranges = dataclasses.replace(
            ranges, delivery_steepness=(args.steepness, args.steepness)
        )

    def train() -> list[LinkSeries]:
        return [
            s
            for seed in args.train_seeds
            for s in collect(draw_field(seed, ranges), duration_s=args.duration)
        ]

    def test() -> Iterator[Episode]:
        for seed in args.test_seeds:
            yield run(draw_field(seed, ranges), duration_s=args.duration)

    print(
        report(
            train(),
            test(),
            horizons_s=args.horizons,
            history_s=args.history,
            warmup_s=WARMUP_S,
            cost=args.cost,
        )
    )


if __name__ == "__main__":
    main()
