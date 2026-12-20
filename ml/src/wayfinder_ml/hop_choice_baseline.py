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
noiseless delivery map, so this measures the pick a forecast would make and
not the traffic it would then attract. `hop_choice` holds the numpy-only half.
"""

from __future__ import annotations

import argparse
import dataclasses
import math
from collections.abc import Iterable, Iterator, Sequence

import numpy as np
from wayfinder_sim.randomise import FieldDraw, FieldRanges, draw_field

from . import hop_choice, link_trend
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
from .oracle import Edge

POLICIES: tuple[str, ...] = ("quality", "quality + trend", "quality + loss ahead")
"""The forecasters that rank candidates, by their `link_trend` names:
the reactive control, history, and geometry. Each differs from the control
by its extra column alone."""

REACTIVE = "quality"
"""The forecaster every other policy's change is counted against."""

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
    """Each directed pair's noiseless delivery per whole second."""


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
    its routes with a next hop, and the field's noiseless delivery map."""
    routes: list[Route] = []
    series = collect(
        field,
        duration_s=duration_s,
        gnss=gnss,
        observe=lambda t, snap: routes.extend(_routes(t, snap)),
    )
    seconds = range(duration_s + 1)
    delivery = {
        (a, b): np.array([field.delivery_at(a, b, t) for t in seconds])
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
) -> str:
    """Three Markdown tables, from forecasters fitted on `train`'s links and
    scored on `test`'s choices. `test` is read once, an episode at a time, so
    it may be a generator: only each row's costs are kept.

    The first table scores each policy at each horizon; `vs quality` is the
    share of rows where its pick differs from the reactive forecaster's. The
    second takes only the rows where a forecaster and `quality` pick
    differently and scores both there: the rows where the extra column is
    all that changed the pick. The third splits the router's misses now by
    whether it bypassed the destination (`hop_choice.bypasses`), at the
    first horizon's rows."""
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
    for e in test:
        for h in horizons_s:
            rows = hop_choice.choices(
                e.routes,
                e.series,
                e.delivery,
                horizon_s=h,
                history_s=history_s,
                warmup_s=warmup_s,
            )
            floor[h].append(np.array([r.cost_ahead.min() for r in rows], dtype=float))
            if h == horizons_s[0]:
                missed.append(hop_choice.bypasses(rows))
            for name, pick in hop_choice.picks(rows, fitted[h]).items():
                cost, _ = hop_choice.picked_costs(rows, pick)
                picked[h].setdefault(name, []).append(cost)
                index[h].setdefault(name, []).append(pick)

    policy = [
        (
            "| horizon s | policy | choices | best ahead | regret ETX | best ETX "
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
        "\n".join(policy) + "\n\n" + "\n".join(changed) + "\n\n" + _bypass_table(missed)
    )


def _bypass_table(parts: Sequence[hop_choice.Bypasses]) -> str:
    """The router's misses now (more than 0.5 ETX over the cheapest
    candidate), split by whether it bypassed the destination, pooled over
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
        )
    )


if __name__ == "__main__":
    main()
