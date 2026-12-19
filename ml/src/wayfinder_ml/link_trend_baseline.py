"""Link-quality forecasting (wf-9): drive drawn fields and report whether a
link's history predicts its future delivery better than its present does.

    uv run python -m wayfinder_ml.link_trend_baseline \\
        --train-seeds 0:30 --test-seeds 30:50 --horizons 5,15,30

Each seed is one `draw_field` episode over `MOBILE` (every radio moving, at
10 to 25 m/s) unless `--ranges default`. Every node's link table and one-hop
TQ are read once per simulated second (`collect`). Training and held-out
seeds never share an episode. `link_trend` holds the numpy-only half.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import math
from collections.abc import Sequence

import numpy as np
from wayfinder_sim.randomise import FieldDraw, FieldRanges, draw_field

from . import link_trend
from .generate import router_snapshot
from .link_trend import LinkSeries

MOBILE = FieldRanges(mobile_fraction=(1.0, 1.0), speed_m_s=(10.0, 25.0))
"""`FieldRanges`' defaults, but every radio moves, at 10 to 25 m/s (a car to a
small drone). On the defaults (up to half the radios at 1 to 15 m/s), under
1% of links change their delivery by `link_trend.MOVING` within 5 s, which
leaves a forecaster nothing to forecast."""

DURATION_S = 120
WARMUP_S = 10
"""Seconds before any row is read, while the mesh converges. The same as
`wayfinder-ml generate`'s usual warmup on `random_field.py`."""
HISTORY_S = 10
HORIZONS_S = (5, 15, 30)


def collect(field: FieldDraw, *, duration_s: int = DURATION_S) -> list[LinkSeries]:
    """Run `field` for `duration_s` seconds and return one `LinkSeries` per
    directed link any node's link table held at some second, in
    `(node, neighbor)` order.

    Second 0 is read before the clock starts, so its router columns are NaN.
    `delivery` is `field.delivery_at`, the noiseless map.
    """
    sim = field.build_simulation()
    n = duration_s + 1
    seen: dict[tuple[str, str], dict[str, np.ndarray]] = collections.defaultdict(
        lambda: {
            "quality": np.full(n, math.nan),
            "tq": np.full(n, math.nan),
            "frames": np.full(n, math.nan),
        }
    )
    for t in range(1, n):
        sim.env.run(until=t * 1000)
        for node in field.names:
            snap = router_snapshot(sim, node)
            one_hop = {
                o.originator: max(
                    (p.last_tq for p in o.paths if p.neighbor == o.originator),
                    default=0,
                )
                for o in snap.originators
            }
            for link in snap.links:
                row = seen[(node, link.neighbor)]
                row["quality"][t] = link.ewma_quality / 255
                row["frames"][t] = link.sample_count
                row["tq"][t] = one_hop.get(link.neighbor, 0) / 255

    return [
        LinkSeries(
            node=a,
            neighbor=b,
            quality=cols["quality"],
            tq=cols["tq"],
            frames=cols["frames"],
            delivery=np.array([field.delivery_at(a, b, t) for t in range(n)]),
        )
        for (a, b), cols in sorted(seen.items())
    ]


def report(
    train: Sequence[LinkSeries],
    test: Sequence[LinkSeries],
    *,
    horizons_s: Sequence[int] = HORIZONS_S,
    history_s: int = HISTORY_S,
    warmup_s: int = 0,
) -> str:
    """A Markdown table: each forecaster's error at each horizon on `test`,
    after fitting on `train`."""
    lines = [
        "| horizon s | forecaster | rows | moving | MAE | MAE moving | MAE still |",
        "|---|---|---|---|---|---|---|",
    ]
    for h in horizons_s:
        scores = link_trend.evaluate(
            train, test, horizon_s=h, history_s=history_s, warmup_s=warmup_s
        )
        for name, s in scores.items():
            share = s.moving_rows / s.rows if s.rows else math.nan
            lines.append(
                f"| {h} | {name} | {s.rows} | {share:.1%} | {s.mae:.4f} "
                f"| {s.mae_moving:.4f} | {s.mae_still:.4f} |"
            )
    return "\n".join(lines)


def _seeds(text: str) -> range:
    lo, _, hi = text.partition(":")
    return range(int(lo), int(hi))


def main(argv: Sequence[str] | None = None) -> None:
    """Command-line entry point; see the module docstring."""
    parser = argparse.ArgumentParser(
        description="Report whether a link's history forecasts its delivery."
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
        help="pin every field's delivery waterfall to this width (1/dB), so "
        "one quality maps to one delivery on every field, as on one radio type",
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

    def series(seeds: range) -> list[LinkSeries]:
        return [
            s
            for seed in seeds
            for s in collect(draw_field(seed, ranges), duration_s=args.duration)
        ]

    print(
        report(
            series(args.train_seeds),
            series(args.test_seeds),
            horizons_s=args.horizons,
            history_s=args.history,
            warmup_s=WARMUP_S,
        )
    )


if __name__ == "__main__":
    main()
