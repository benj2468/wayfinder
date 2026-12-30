"""Design 71's random fields on the built router, to 240 s, with every dropper
and under both timings (wf-izh1).

Design 71 §4 measured these fields on a throwaway router; §11 measured them
again on the built one, but only to 89 s, under `timing="tick"`, and without
the droppers by number. This runs the rest.

**Setup.** `delivery_rank_shadow.py`'s fields and arms (`build_field`,
`ARMS`): a signed mesh, the `COUNTS` busiest relays captured from `ONSET_S`,
`FLOWS` streams between the others at `RATE_HZ`, to `END_S`. Each field runs
once per arm, with tracking off and on, under each of `TIMINGS`. With tracking
off there are no reports and so no rule: the router as it was before design
71 on these fields ("off").

**What is measured**, over the packets each flow sends: the share delivered
from `MEASURE_FROM_S` to `MEASURE_TO_S` (`early`, §11's window) and from
`MEASURE_TO_S` to `LATE_TO_S` (`late`, §4's, which counts every return to a
dropper); over both windows, the radio sends per packet and the share that
looped, counted from `Flow.hops` (some radio sent it twice, whether or not it
then arrived); and each source's `data_not_delivered` alarms, read from
`driver.alarms()` every `ALARM_POLL_S`, as the number of (source, subject)
pairs raised against a captured radio and against an honest one.

RESULTS

Run: `uv run --group sim python sim/scenarios/failing_fields.py [--seeds N]
[--mac-offset N] [--jobs N] [--quick]`
"""

from __future__ import annotations

import dataclasses
import functools
import itertools
import statistics
from random import Random

import wayfinder_py as wf
from compromised_sweep import MEASURE_FROM_S, MEASURE_TO_S, SEEDS
from delivery_rank_shadow import ARMS, COUNTS, LATE, build_field
from shared_relay import _revisits
from wayfinder_sim.scenario import TIMINGS
from wayfinder_sim.sweep import arguments, run_over

LATE_TO_S = LATE.to_s
ALARM_POLL_S = 1.0


@dataclasses.dataclass(frozen=True)
class Run:
    """One field under one cell."""

    count: int
    arm: str
    tracked: bool
    timing: str
    seed: int
    delivered_early: float
    """Mean over flows, packets sent from `MEASURE_FROM_S` to `MEASURE_TO_S`."""
    delivered_late: float | None
    """The same from `MEASURE_TO_S` to `LATE_TO_S`; `None` on a shorter run."""
    sends_per_packet: float
    looped: float
    """The share of packets some radio sent twice."""
    alarmed_captured: int
    """(source, captured radio) pairs a source's router raised the alarm on."""
    alarmed_honest: int
    """(source, honest radio) pairs. Not all false: an honest relay on a poor
    link can deliver under half of what it is sent."""


def run_one(
    count: int,
    arm: str,
    tracked: bool,
    timing: str,
    seed: int,
    *,
    mac_offset: int = 0,
    to_s: float = LATE_TO_S,
) -> Run:
    """Run `seed`'s field in one cell, measuring the packets sent up to
    `to_s`. Raises `RuntimeError` if a flow has no route at the onset."""
    sim, captured, flows, streams = build_field(
        seed,
        count,
        arm,
        mac_seed=seed + mac_offset,
        until_s=to_s + 1.0,
        track_data=tracked,
        timing=timing,
    )
    sources = sorted({src for src, _ in flows})
    names = {str(sim.mac(n)): n for n in sim.node_names}
    alarmed: set[tuple[str, str]] = set()
    end_s = to_s + 1.0
    while sim.env.now / 1000.0 < end_s:
        sim.run(until_s=min(sim.env.now / 1000.0 + ALARM_POLL_S, end_s))
        for src in sources:
            alarmed |= {
                (src, names[str(subject)])
                for kind, subject in sim.driver(src).alarms()
                if kind == "data_not_delivered" and str(subject) in names
            }

    def delivered(from_s: float, until: float) -> float | None:
        ratios = [
            r for f in streams if (r := f.delivery_ratio(from_s, until)) is not None
        ]
        return statistics.fmean(ratios) if ratios else None

    packets = [
        (f, seq) for f in streams for seq, t in f.sent if MEASURE_FROM_S <= t <= to_s
    ]
    early = delivered(MEASURE_FROM_S, min(MEASURE_TO_S, to_s))
    assert early is not None
    return Run(
        count=count,
        arm=arm,
        tracked=tracked,
        timing=timing,
        seed=seed,
        delivered_early=early,
        delivered_late=delivered(MEASURE_TO_S, to_s) if to_s > MEASURE_TO_S else None,
        sends_per_packet=sum(len(f.hops(s)) for f, s in packets) / len(packets),
        looped=sum(_revisits(f.hops(s)) for f, s in packets) / len(packets),
        alarmed_captured=sum(n in captured for _, n in alarmed),
        alarmed_honest=sum(n not in captured for _, n in alarmed),
    )


def _cell(key: tuple[int, str, bool, str, int], **kw) -> list[Run]:
    return [run_one(*key, **kw)]


def gain(off: list[Run], on: list[Run], field: str, draws: int = 10_000) -> str:
    """Mean of on minus off in points, paired by seed, with a 95% bootstrap
    interval over seeds."""
    by_seed = {r.seed: getattr(r, field) for r in off}
    diffs = [100 * (getattr(r, field) - by_seed[r.seed]) for r in on]
    rng = Random(0)
    means = sorted(
        statistics.fmean(rng.choices(diffs, k=len(diffs))) for _ in range(draws)
    )
    low, high = means[int(0.025 * draws)], means[int(0.975 * draws)]
    return f"{statistics.fmean(diffs):+.1f} [{low:+.1f}, {high:+.1f}]"


def table(runs: list[Run]) -> str:
    """Means over seeds, one row per cell, tracking off beside on."""

    def mean(rs: list[Run], field: str) -> str:
        xs = [x for r in rs if (x := getattr(r, field)) is not None]
        return f"{statistics.fmean(xs):.3f}" if xs else "-"

    def pct(rs: list[Run], field: str) -> str:
        return f"{statistics.fmean(getattr(r, field) for r in rs):.2%}"

    by: dict[tuple[str, int, str, bool], list[Run]] = {}
    for r in runs:
        by.setdefault((r.timing, r.count, r.arm, r.tracked), []).append(r)
    rows = [
        (
            "| timing | captured | arm | delivered early, off / on | change "
            "| late, off / on | change | sends per packet, off / on "
            "| looped, off / on | alarms on captured / others, on |"
        ),
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for timing, count, arm in itertools.product(TIMINGS, COUNTS, ARMS):
        off, on = (by.get((timing, count, arm, t)) for t in (False, True))
        if not off or not on:
            continue
        late = "-" if on[0].delivered_late is None else gain(off, on, "delivered_late")
        rows.append(
            f"| {timing} | {count} | {arm} "
            f"| {mean(off, 'delivered_early')} / {mean(on, 'delivered_early')} "
            f"| {gain(off, on, 'delivered_early')} "
            f"| {mean(off, 'delivered_late')} / {mean(on, 'delivered_late')} "
            f"| {late} "
            f"| {mean(off, 'sends_per_packet')} / {mean(on, 'sends_per_packet')} "
            f"| {pct(off, 'looped')} / {pct(on, 'looped')} "
            f"| {sum(r.alarmed_captured for r in on)} / "
            f"{sum(r.alarmed_honest for r in on)} over {len(on)} fields |"
        )
    return "\n".join(rows)


def main() -> None:
    parser = arguments(__doc__, seeds=len(SEEDS), export=False)
    parser.add_argument("--quick", action="store_true", help="to 89 s")
    parser.add_argument(
        "--timing", choices=TIMINGS, action="append", help="only these (repeatable)"
    )
    args = parser.parse_args()
    wf.init_tracing()
    to_s = MEASURE_TO_S if args.quick else LATE_TO_S
    keys = list(
        itertools.product(
            COUNTS, ARMS, (False, True), args.timing or TIMINGS, range(args.seeds)
        )
    )
    runs, _ = run_over(
        functools.partial(_cell, mac_offset=args.mac_offset, to_s=to_s),
        keys,
        jobs=args.jobs,
    )
    print(table(runs))


if __name__ == "__main__":
    main()
