"""Convergence sweep: power on a field, and time how long until every radio
holds a route to every other, against how deep the field is and how fast it
advertises.

`scale.py` asks this of square grids growing to 144 radios, on one schedule.
This asks it of fields drawn from a seed (`randomise.draw_field` over
`RANGES`: 6 to 24 static radios over 0.4 to 1.5 km, on a drawn 2.4 GHz
channel), at three Trickle schedules a decade apart (`SCHEDULES_MS`), so the
answer is about a population of topologies and how it moves with the
schedule. Every field runs once per schedule, from the same seed, which also
draws the radios' Trickle jitter (`mac_seed`), so the seeds sample many OGM
schedules rather than one. `--mac-offset N` draws other jitter for the same
fields.

**Coverage, not traffic.** Every `SAMPLE_MS` the run asks each radio's router
whether it holds a route to each other radio (`Simulation.has_route`), and
records the share of ordered pairs that do. No data flows, so nothing but the
routers' own adverts is on the air. A route held is not a packet delivered:
this is the time until the routing tables are complete, the earliest a
freshly deployed field could carry traffic between any two radios.

**Two times per run** (`coverage_times`):

- *first full*: the first sample at which every ordered pair holds a route.
- *settled*: the first sample from which every pair holds a route to the end
  of the run (`END_S`). A run whose coverage is not full at its last sample
  has not settled; it is counted (`Schedule.unsettled`) and sorts above every
  measured time, so a median it lands on reads "not within the run" rather
  than leaving the run out and flattering the schedule.

Between the two, coverage can drop: a route held and then lost. Each run
counts the drops (`Convergence.drops`). The fields are static, so a drop is
not a radio moving away; that is all this sweep establishes about it. What
does cost the route is not established here. Per-frame fading on a marginal
link is one candidate; path selection ignoring missed OGMs (#227) and a dead
relay's frozen TQ (#166) are others.

**What a schedule costs** is its steady advert traffic: frames per radio per
second over the second half of the run (`Convergence.frames_per_radio_s`),
after Trickle has backed off to `i_max` on a settled field.

**Depth** is the field's hop diameter at power-on
(`FieldDraw.hop_diameter`): the most hops any pair needs over links of at
least `CONNECTED_DELIVERY` noiseless delivery. A route across d hops needs
at least d advert relays, and each relay waits for its own Trickle interval,
so first full coverage is expected to grow with depth and with `i_min`.

What drawing the jitter moved is in `sim/README.sim.md`, "A seed does not pick
the OGM schedule unless asked".

Run: `uv run --group sim python sim/scenarios/convergence_sweep.py [--seeds N]
[--mac-offset N] [--export DIR]`
"""

from __future__ import annotations

import argparse
import dataclasses
import itertools
import math
import statistics
from collections.abc import Iterable, Sequence
from pathlib import Path

import wayfinder_py as wf
from wayfinder_sim.node import Node
from wayfinder_sim.randomise import FieldDraw, FieldRanges, draw_field
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase
from wayfinder_sim.topology import shared_lan

RANGES = FieldRanges(mobile_fraction=(0.0, 0.0))
"""`FieldRanges`' defaults with nothing moving. Cold-start convergence is a
property of a deployed field; on a moving one a route lost later could be a
radio driving away, which is a different question."""

SCHEDULES_MS: tuple[tuple[int, int], ...] = ((50, 500), (200, 2000), (1000, 10_000))
"""(i_min, i_max) Trickle schedules, a decade apart, each with `i_max` ten
times `i_min` (`failover.py`'s ratio). The middle one is `Node`'s default."""

DEFAULT_SCHEDULE_MS = (200, 2000)
"""The schedule the headline numbers are about: what a node runs unless
configured otherwise."""

END_S = 60.0
"""How long each run lasts: six `i_max` rounds of the slowest schedule, so
even it has backed off and had time to settle."""

SAMPLE_MS = 100
"""How often coverage is sampled; the resolution of every time reported. It
is twice the fastest schedule's `i_min`, so that schedule's times sit at the
sampling floor: they bound its convergence from above, they do not resolve
it."""

MIN_MEDIAN_FIELDS = 15
"""The fewest fields a depth bin needs before the headline quotes its median.
Deep fields are rare in the drawn population, and their times vary most: over
seeds 0-39 the seven 3-hop fields' median first-full time read 1.0 to 7.6 s
across re-rolls of the schedule or the channel alone, while the 15 and 17
fields at 1 and 2 hops moved by 0.1 s at most (sim/README.sim.md)."""

SEEDS = tuple(range(40))


@dataclasses.dataclass(frozen=True)
class Convergence:
    """One field under one schedule."""

    seed: int
    nodes: int
    diameter: int | None
    """The field's hop diameter at power-on (`FieldDraw.hop_diameter`)."""
    trickle_ms: tuple[int, int]
    first_full_s: float | None
    """When every ordered pair first held a route; `None` if never."""
    settled_s: float | None
    """When coverage became full and stayed so to the end; `None` if it was
    not full at the end."""
    drops: int
    """Times coverage fell from full after `first_full_s`."""
    frames_per_radio_s: float
    """Frames each radio sent per second, on average, over the second half
    of the run."""


def coverage_times(
    times_s: Sequence[float], coverage: Sequence[float]
) -> tuple[float | None, float | None, int]:
    """`(first_full_s, settled_s, drops)` from a coverage series sampled at
    `times_s`. Full means every pair (coverage 1.0). `settled_s` is the start
    of the final full stretch, `None` if the last sample is not full; `drops`
    counts falls from full to not."""
    full = [c >= 1.0 for c in coverage]
    first = next((t for t, f in zip(times_s, full) if f), None)
    settled = None
    if full and full[-1]:
        i = len(full) - 1
        while i > 0 and full[i - 1]:
            i -= 1
        settled = times_s[i]
    drops = sum(a and not b for a, b in itertools.pairwise(full))
    return first, settled, drops


def run_field(
    draw: FieldDraw,
    trickle_ms: tuple[int, int],
    *,
    end_s: float = END_S,
    mac_seed: int | None = None,
) -> Convergence:
    """Power on `draw` with every radio on `trickle_ms`, run to `end_s` with
    no traffic, and time its route coverage. `mac_seed` draws the radios' OGM
    schedule (`Simulation`'s parameter of that name)."""
    nodes = [
        Node(n, mobility=m, trickle=trickle_ms)
        for n, m in zip(draw.names, draw.mobilities)
    ]
    sim = Simulation(
        nodes,
        shared_lan(list(draw.names), draw.radio),
        seed=draw.seed,
        mac_seed=mac_seed,
    )
    pairs = list(itertools.permutations(draw.names, 2))
    sim.record(
        "coverage",
        lambda s: (
            sum(s.has_route(a, b) for a, b in pairs) / len(pairs) if pairs else 1.0
        ),
    )
    sim.record("frames", lambda s: sum(s.tx_frames(n) for n in draw.names))
    rec = sim.run(until_s=end_s, sample_interval_ms=SAMPLE_MS)
    first, settled, drops = coverage_times(rec.times_s, rec.column("coverage"))

    frames = rec.column("frames")
    half = next(i for i, t in enumerate(rec.times_s) if t >= end_s / 2)
    span_s = rec.times_s[-1] - rec.times_s[half]
    fps = (frames[-1] - frames[half]) / (draw.node_count * span_s) if span_s else 0.0
    return Convergence(
        seed=draw.seed,
        nodes=draw.node_count,
        diameter=draw.hop_diameter(),
        trickle_ms=trickle_ms,
        first_full_s=first,
        settled_s=settled,
        drops=drops,
        frames_per_radio_s=fps,
    )


def _censored(values: Iterable[float | None]) -> list[float]:
    return [math.inf if v is None else v for v in values]


@dataclasses.dataclass(frozen=True)
class Schedule:
    """Every run of one schedule, or of one schedule at one depth."""

    trickle_ms: tuple[int, int]
    diameter: int | None
    """The depth these runs share; `None` for a row over every depth."""
    runs: int
    never_full: int
    unsettled: int
    dropped: int
    """Runs whose coverage fell from full at least once."""
    median_first_full_s: float
    """`math.inf` if the median run never had full coverage."""
    median_settled_s: float
    """`math.inf` if the median run had not settled by the end."""
    frames_per_radio_s: float


def summarise(
    runs: Sequence[Convergence], *, by_diameter: bool = False
) -> list[Schedule]:
    """One row per schedule (in the order first seen), or per schedule and
    depth if `by_diameter`. A run that never got full, or never settled,
    counts as slower than every run that did."""

    def key(r: Convergence):
        return (r.trickle_ms, r.diameter if by_diameter else None)

    groups: dict[tuple, list[Convergence]] = {}
    for r in runs:
        groups.setdefault(key(r), []).append(r)
    schedules = list(dict.fromkeys(r.trickle_ms for r in runs))
    ordered = sorted(
        groups.items(),
        key=lambda kv: (schedules.index(kv[0][0]), kv[0][1] or 0),
    )
    return [
        Schedule(
            trickle_ms=trickle,
            diameter=diameter,
            runs=len(group),
            never_full=sum(r.first_full_s is None for r in group),
            unsettled=sum(r.settled_s is None for r in group),
            dropped=sum(r.drops > 0 for r in group),
            median_first_full_s=statistics.median(
                _censored(r.first_full_s for r in group)
            ),
            median_settled_s=statistics.median(_censored(r.settled_s for r in group)),
            frames_per_radio_s=statistics.mean(r.frames_per_radio_s for r in group),
        )
        for (trickle, diameter), group in ordered
    ]


def run_sweep(
    seeds: Iterable[int] = SEEDS,
    schedules: Sequence[tuple[int, int]] = SCHEDULES_MS,
    *,
    end_s: float = END_S,
    mac_offset: int = 0,
) -> tuple[list[Convergence], list[int]]:
    """Every seed under every schedule, each seed on OGM jitter of its own
    (`mac_seed = seed + mac_offset`): another `mac_offset` is another draw of
    the jitter over the same fields. Returns the runs and the seeds whose
    field could not be drawn (`draw_field` found no connected placement)."""
    runs: list[Convergence] = []
    skipped: list[int] = []
    for seed in seeds:
        try:
            draw = draw_field(seed, RANGES)
        except ValueError:
            skipped.append(seed)
            continue
        runs.extend(
            run_field(draw, t, end_s=end_s, mac_seed=seed + mac_offset)
            for t in schedules
        )
    return runs, skipped


def _label(trickle_ms: tuple[int, int]) -> str:
    return f"{trickle_ms[0]}–{trickle_ms[1]} ms"


def _depth(row: Schedule) -> str:
    hops = "hop" if row.diameter == 1 else "hops"
    fields = "field" if row.runs == 1 else "fields"
    return f"{row.diameter} {hops} deep ({row.runs} {fields})"


def _fmt(value: float) -> str:
    return "not within the run" if math.isinf(value) else f"{value:.1f} s"


def _cell(value: float) -> float | str:
    return "—" if math.isinf(value) else round(value, 1)


def _finite(value: float) -> float | None:
    return None if math.isinf(value) else value


def print_summary(runs: Sequence[Convergence], skipped: Sequence[int]) -> None:
    print("Convergence sweep — static drawn fields, no traffic")
    if skipped:
        print(f"  skipped seeds (no connected placement): {list(skipped)}")
    print(
        "  schedule          depth  runs  first full (median)  settled (median)"
        "  unsettled  dropped  frames/s/radio"
    )
    for row in summarise(runs) + summarise(runs, by_diameter=True):
        depth = "all" if row.diameter is None else str(row.diameter)
        print(
            f"  {_label(row.trickle_ms):<16}  {depth:>5}  {row.runs:>4}"
            f"  {_fmt(row.median_first_full_s):>19}  {_fmt(row.median_settled_s):>16}"
            f"  {row.unsettled:>9}  {row.dropped:>7}  {row.frames_per_radio_s:>14.2f}"
        )


def showcase(runs: Sequence[Convergence], *, seeds: int) -> Showcase:
    """The results-page entry: time to full route coverage by depth and
    schedule, and what each schedule costs on the air."""
    rows = summarise(runs)
    deep = summarise(runs, by_diameter=True)
    default = next(r for r in rows if r.trickle_ms == DEFAULT_SCHEDULE_MS)
    at_default = [r for r in deep if r.trickle_ms == DEFAULT_SCHEDULE_MS]
    # Depth is a property of the field, so every schedule bins the same fields.
    # Compact, because a chart caption is capped at 25 words.
    counts = (
        f"Fields at depth {', '.join(str(r.diameter) for r in at_default)}: "
        f"{', '.join(str(r.runs) for r in at_default)}."
    )
    medianable = [r for r in at_default if r.runs >= MIN_MEDIAN_FIELDS]
    bins = f"depths with fewer than {MIN_MEDIAN_FIELDS} fields are in the chart only"
    if len(medianable) < 2:  # A short sweep: no two depths to compare.
        medianable = at_default
        bins = (
            f"fewer than two depths had {MIN_MEDIAN_FIELDS} fields, "
            "so every depth counts"
        )
    shallow = min(medianable, key=lambda r: r.diameter or 0)
    deepest = max(medianable, key=lambda r: r.diameter or 0)
    return Showcase(
        slug="convergence-sweep",
        title="Power on a field, and wait for every route",
        category="planning",
        scenario="sim/scenarios/convergence_sweep.py",
        question=(
            "After I switch every radio on, how long until any radio can reach any "
            "other, and how does that change with how deep the field is and how fast "
            "it advertises?"
        ),
        headlines=[
            Headline(
                _fmt(default.median_first_full_s),
                "median until every radio held a route to every other",
                f"{_label(DEFAULT_SCHEDULE_MS)} adverts, {default.runs} fields",
            ),
            Headline(
                f"{_fmt(shallow.median_first_full_s)} → {_fmt(deepest.median_first_full_s)}",
                f"{_depth(shallow)} → {_depth(deepest)}",
                f"median, {_label(DEFAULT_SCHEDULE_MS)}; {bins}",
            ),
            Headline(
                f"{default.dropped} of {default.runs}",
                "fields that lost a route again after full coverage",
                f"{default.unsettled} still not settled at {END_S:.0f} s",
            ),
        ],
        summary=(
            f"With default adverts, a median field had every route in "
            f"{_fmt(default.median_first_full_s)}. Deeper fields take longer, and on "
            f"{default.dropped} of {default.runs} fields routes came and went before "
            "settling. A faster schedule converges sooner and costs more frames."
        ),
        method=(
            f"Each of {seeds} seeds draws a different static field from "
            "wayfinder_sim.randomise: 6 to 24 radios over 0.4 to 1.5 km, on a drawn 14 to "
            "24 dBm 2.4 GHz channel with per-frame fading, all on one uncontended shared "
            "segment. Every radio runs the real wayfinder router inside a discrete-event "
            "simulation and is powered on at t = 0. Each field runs once per Trickle "
            f"schedule ({', '.join(_label(s) for s in SCHEDULES_MS)}) for {END_S:.0f} s "
            "with no traffic. Every "
            f"{SAMPLE_MS} ms the run asks every router whether it holds a route to every "
            f"other radio, so times under the {_label(SCHEDULES_MS[0])} schedule are at the "
            "sampling floor: an upper bound, not a resolved time. First full is the first sample where all of them do; settled is "
            "the start of the final stretch where all of them do, and a field not full at "
            "the end counts as slower than any that settled. Depth is the most hops any "
            "pair needs at power-on over links that deliver at least half their frames "
            "without fading. Cost is frames per radio per second over the run's second "
            "half. A held route is not a delivered packet: this is when the tables are "
            "complete, not a delivery measurement."
        ),
        charts=[
            Chart(
                title="Time to full coverage, by depth",
                x_label="hop diameter at power-on",
                y_label="median time to first full coverage (s)",
                series=[
                    Series(
                        _label(s),
                        [r.diameter for r in deep if r.trickle_ms == s],
                        [
                            _finite(r.median_first_full_s)
                            for r in deep
                            if r.trickle_ms == s
                        ],
                        kind="line",
                    )
                    for s in dict.fromkeys(r.trickle_ms for r in rows)
                ],
                caption=f"{counts} A depth of one field is its time, not a median.",
            ),
            Chart(
                title="Settled coverage vs. what it costs",
                x_label="frames / s / radio",
                y_label="time to settled coverage (s)",
                series=[
                    Series(
                        _label(row.trickle_ms),
                        [r.frames_per_radio_s for r in group],
                        [r.settled_s for r in group],
                        kind="scatter",
                    )
                    for row in rows
                    if (group := [r for r in runs if r.trickle_ms == row.trickle_ms])
                ],
                caption="One point per field. Fields not settled by the end are not plotted; the table counts them.",
            ),
        ],
        table=[
            [
                "schedule",
                "frames/s/radio",
                "fields",
                "median first full (s)",
                "median settled (s)",
                "lost a route after full",
                "not settled by the end",
            ]
        ]
        + [
            [
                _label(row.trickle_ms),
                round(row.frames_per_radio_s, 2),
                row.runs,
                _cell(row.median_first_full_s),
                _cell(row.median_settled_s),
                row.dropped,
                row.unsettled,
            ]
            for row in rows
        ],
        params={
            "seeds": seeds,
            "schedules_ms": [list(s) for s in SCHEDULES_MS],
            "end_s": END_S,
            "sample_ms": SAMPLE_MS,
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=len(SEEDS))
    parser.add_argument(
        "--mac-offset",
        type=int,
        default=0,
        help="draw every seed's OGM jitter from seed + this, over the same fields",
    )
    parser.add_argument(
        "--export", type=Path, help="write showcase JSON into this directory"
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    runs, skipped = run_sweep(seeds=range(args.seeds), mac_offset=args.mac_offset)
    print_summary(runs, skipped)
    for r in runs:
        print(
            f"  seed {r.seed:>2} {_label(r.trickle_ms):<14} radios {r.nodes:>2}"
            f" depth {r.diameter} first {r.first_full_s} settled {r.settled_s}"
            f" drops {r.drops} fps {r.frames_per_radio_s:.2f}"
        )
    if args.export and runs:
        path = write_showcase(
            showcase(runs, seeds=args.seeds - len(skipped)), args.export
        )
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
