"""Fading sweep: the same random fields with and without fading, and what that
does to delivery and to route changes. It produces the table in design 57 §1.

Both settings draw `random_field.FADED`'s field (per-frame noise of 0.5 to
1.5 dB, everything else at its default), so the only difference is
`FadingRanges`. A field whose shadows would cut it in two at the start is
placed again, so a few seeds (4 of the first 100) differ in placement too.

Each field carries `TRAFFIC`: three streams from 10 s, each at its own rate of
1 to 5 packets a second. It runs for `END_S`, and three numbers are read:

- *delivery*: the mean over the three streams of the share delivered, over the
  whole run;
- *next-hop changes a minute*: every second from `WATCH_FROM_S`, each stream's
  source is asked for its next hop. A different answer from the second before
  counts as one change, gaining or losing a route included. The three streams'
  changes are added up;
- *hop diameter*: `FieldDraw.hop_diameter`, the longest shortest path over
  good links at the start.

Run (about two minutes on four cores):
`uv run --group sim python sim/scenarios/fading_sweep.py [--seeds N]
[--mac-offset N] [--jobs N]`
"""

from __future__ import annotations

import functools
import math
from collections.abc import Sequence
from dataclasses import dataclass
from statistics import fmean, stdev

from wayfinder_sim.randomise import (
    FadingRanges,
    FieldRanges,
    TrafficRanges,
    draw_field,
)
from wayfinder_sim.scenario import MacSeed
from wayfinder_sim.sweep import arguments, run_over

RANGES = FieldRanges(noise_sigma_db=(0.5, 1.5))
"""`random_field.FADED`, for both settings."""

TRAFFIC = TrafficRanges(streams=(3, 3))
END_S = 80.0
WATCH_FROM_S = 20.0
"""When next-hop changes start to count: ten seconds into the streams."""


@dataclass(frozen=True)
class Outcome:
    """One field's run."""

    delivery: float
    """Mean share delivered over the field's streams, 0 to 1."""
    changes_per_minute: float
    """Next-hop changes a minute, summed over the streams."""
    hop_diameter: int
    """The field's hop diameter at the start."""


def run_field(
    seed: int, faded: bool, end_s: float = END_S, *, mac_seed: MacSeed = None
) -> Outcome:
    """Run `seed`'s field to `end_s`, with or without `FadingRanges`. `end_s`
    must be after `WATCH_FROM_S`. `mac_seed` draws the run's OGM schedule
    (`FieldDraw.build_simulation`)."""
    field = draw_field(
        seed, RANGES, fading=FadingRanges() if faded else None, traffic=TRAFFIC
    )
    sim = field.build_simulation(mac_seed=mac_seed)
    pairs = [(stream.src, stream.dst) for stream in field.streams]
    seen: dict[tuple[str, str], str | None] = {}
    changes = 0

    def watch() -> None:
        nonlocal changes
        for pair in pairs:
            hop = sim.next_hop(*pair)
            changes += pair in seen and seen[pair] != hop
            seen[pair] = hop

    sim.every(1.0, watch, start_s=WATCH_FROM_S)
    sim.run(until_s=end_s)
    return Outcome(
        delivery=fmean(flow.delivery_ratio() for flow in sim.flows),
        changes_per_minute=changes * 60.0 / (end_s - WATCH_FROM_S),
        hop_diameter=field.hop_diameter() or 0,
    )


def _run_seed(seed: int, faded: bool, mac_offset: int) -> list[Outcome]:
    return [run_field(seed, faded, mac_seed=seed + mac_offset)]


def run_sweep(
    seeds: Sequence[int], *, mac_offset: int = 0, jobs: int = 1
) -> dict[bool, list[Outcome]]:
    """Every seed's field without fading (`False`) and with it, in seed order,
    each seed on an OGM schedule of its own (`mac_seed = seed + mac_offset`)
    that both settings share."""
    return {
        faded: run_over(
            functools.partial(_run_seed, faded=faded, mac_offset=mac_offset),
            seeds,
            jobs=jobs,
        )[0]
        for faded in (False, True)
    }


def _mean(values: list[float]) -> str:
    """The mean and its standard error."""
    return f"{fmean(values):.2f} ± {stdev(values) / math.sqrt(len(values)):.2f}"


def main() -> None:
    parser = arguments(__doc__, seeds=60, export=False)
    args = parser.parse_args()
    if args.seeds < 2:
        parser.error("--seeds must be at least 2")

    runs = run_sweep(range(args.seeds), mac_offset=args.mac_offset, jobs=args.jobs)
    for faded, outcomes in runs.items():
        print(
            f"{'fading' if faded else 'no fading':10}"
            f"  delivery {_mean([o.delivery for o in outcomes])}"
            f"  changes/min {_mean([o.changes_per_minute for o in outcomes])}"
            f"  hop diameter {fmean(o.hop_diameter for o in outcomes):.2f}"
        )
    lost = [a.delivery - b.delivery for a, b in zip(*runs.values(), strict=True)]
    print(f"delivery lost to fading, field by field: {_mean(lost)}")


if __name__ == "__main__":
    main()
