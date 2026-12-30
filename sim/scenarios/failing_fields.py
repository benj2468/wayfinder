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

Seeds 0-7, `--mac-offset 0`, to 240 s, on 2026-12-30's main (671a0ef1).
"change" is on minus off in points, paired by seed, with a 95% bootstrap
interval over the 8 seeds.

| timing | captured | arm | delivered early, off / on | change | late, off / on | change | sends per packet, off / on | looped, off / on | alarms on captured / others, on |
|---|---|---|---|---|---|---|---|---|---|
| tick | 1 | honest | 0.788 / 0.791 | +0.3 [-0.7, +1.4] | 0.795 / 0.786 | -0.9 [-1.8, -0.1] | 2.043 / 2.039 | 0.07% / 0.08% | 6 / 60 over 8 fields |
| tick | 1 | drops data | 0.678 / 0.704 | +2.6 [-1.7, +8.3] | 0.647 / 0.689 | +4.2 [-0.1, +10.3] | 1.848 / 1.880 | 0.13% / 0.06% | 20 / 86 over 8 fields |
| tick | 1 | drops data, reports | 0.678 / 0.706 | +2.8 [-1.1, +7.0] | 0.647 / 0.674 | +2.7 [-1.0, +7.3] | 1.848 / 1.871 | 0.13% / 0.12% | 20 / 107 over 8 fields |
| tick | 1 | drops reports | 0.788 / 0.789 | +0.1 [-0.9, +1.1] | 0.795 / 0.790 | -0.5 [-1.7, +0.6] | 2.043 / 2.045 | 0.07% / 0.09% | 7 / 59 over 8 fields |
| tick | 1 | waits, drops 25% | 0.755 / 0.758 | +0.2 [-0.3, +0.7] | 0.750 / 0.749 | -0.1 [-1.1, +1.0] | 1.969 / 1.978 | 0.08% / 0.07% | 12 / 84 over 8 fields |
| tick | 1 | waits, drops 3 of 8 | 0.740 / 0.741 | +0.1 [-1.5, +1.9] | 0.734 / 0.732 | -0.2 [-1.3, +1.1] | 1.956 / 1.994 | 0.11% / 0.10% | 15 / 81 over 8 fields |
| tick | 1 | waits, drops 4 of 8 | 0.735 / 0.736 | +0.1 [-2.1, +2.0] | 0.720 / 0.732 | +1.2 [-1.1, +3.1] | 1.944 / 1.945 | 0.08% / 0.11% | 19 / 100 over 8 fields |
| tick | 4 | honest | 0.759 / 0.766 | +0.6 [-0.2, +1.4] | 0.764 / 0.756 | -0.8 [-1.2, -0.3] | 2.112 / 2.123 | 0.20% / 0.22% | 39 / 33 over 8 fields |
| tick | 4 | drops data | 0.300 / 0.380 | +8.0 [+3.2, +12.9] | 0.337 / 0.415 | +7.9 [+2.2, +14.1] | 1.297 / 1.376 | 0.02% / 0.07% | 99 / 68 over 8 fields |
| tick | 4 | drops data, reports | 0.300 / 0.388 | +8.9 [+4.8, +13.1] | 0.337 / 0.379 | +4.2 [+0.3, +8.2] | 1.297 / 1.343 | 0.02% / 0.03% | 98 / 82 over 8 fields |
| tick | 4 | drops reports | 0.759 / 0.760 | +0.1 [-0.7, +0.9] | 0.764 / 0.761 | -0.3 [-1.1, +0.8] | 2.112 / 2.137 | 0.20% / 0.17% | 55 / 42 over 8 fields |
| tick | 4 | waits, drops 25% | 0.630 / 0.613 | -1.7 [-3.4, -0.2] | 0.639 / 0.634 | -0.5 [-1.2, +0.1] | 1.881 / 1.905 | 0.12% / 0.12% | 86 / 67 over 8 fields |
| tick | 4 | waits, drops 3 of 8 | 0.565 / 0.596 | +3.2 [+1.1, +5.4] | 0.578 / 0.601 | +2.3 [+0.5, +3.8] | 1.771 / 1.811 | 0.11% / 0.13% | 90 / 78 over 8 fields |
| tick | 4 | waits, drops 4 of 8 | 0.495 / 0.561 | +6.6 [+4.2, +9.0] | 0.531 / 0.571 | +4.0 [+2.3, +5.6] | 1.670 / 1.732 | 0.07% / 0.14% | 96 / 70 over 8 fields |
| arrival | 1 | honest | 0.798 / 0.796 | -0.2 [-1.4, +0.9] | 0.795 / 0.798 | +0.3 [-0.6, +1.3] | 2.108 / 2.131 | 0.07% / 0.10% | 6 / 43 over 8 fields |
| arrival | 1 | drops data | 0.661 / 0.692 | +3.1 [+0.4, +6.5] | 0.634 / 0.670 | +3.6 [+0.5, +8.9] | 1.880 / 1.927 | 0.07% / 0.08% | 20 / 76 over 8 fields |
| arrival | 1 | drops data, reports | 0.661 / 0.689 | +2.8 [-0.4, +6.8] | 0.634 / 0.660 | +2.6 [-0.4, +7.3] | 1.880 / 1.919 | 0.07% / 0.08% | 20 / 100 over 8 fields |
| arrival | 1 | drops reports | 0.796 / 0.799 | +0.4 [-0.4, +1.2] | 0.793 / 0.793 | +0.0 [-0.5, +0.5] | 2.110 / 2.111 | 0.05% / 0.06% | 6 / 54 over 8 fields |
| arrival | 1 | waits, drops 25% | 0.764 / 0.762 | -0.2 [-1.0, +0.4] | 0.762 / 0.753 | -0.9 [-1.6, -0.3] | 2.065 / 2.073 | 0.06% / 0.08% | 15 / 74 over 8 fields |
| arrival | 1 | waits, drops 3 of 8 | 0.749 / 0.746 | -0.3 [-1.7, +1.0] | 0.732 / 0.736 | +0.4 [-0.6, +1.5] | 2.039 / 2.057 | 0.09% / 0.07% | 17 / 83 over 8 fields |
| arrival | 1 | waits, drops 4 of 8 | 0.730 / 0.750 | +2.0 [+0.2, +3.6] | 0.719 / 0.723 | +0.4 [-0.4, +1.3] | 2.020 / 2.024 | 0.07% / 0.13% | 20 / 82 over 8 fields |
| arrival | 4 | honest | 0.772 / 0.768 | -0.4 [-1.5, +0.6] | 0.769 / 0.766 | -0.2 [-0.9, +0.4] | 2.206 / 2.221 | 0.18% / 0.12% | 33 / 32 over 8 fields |
| arrival | 4 | drops data | 0.308 / 0.346 | +3.8 [+0.7, +6.9] | 0.326 / 0.371 | +4.5 [+1.3, +8.4] | 1.340 / 1.370 | 0.05% / 0.04% | 102 / 71 over 8 fields |
| arrival | 4 | drops data, reports | 0.308 / 0.348 | +4.0 [+0.9, +7.2] | 0.326 / 0.363 | +3.7 [-0.2, +8.3] | 1.340 / 1.369 | 0.05% / 0.04% | 98 / 81 over 8 fields |
| arrival | 4 | drops reports | 0.776 / 0.763 | -1.3 [-2.1, -0.6] | 0.771 / 0.771 | -0.0 [-0.4, +0.4] | 2.240 / 2.245 | 0.12% / 0.11% | 46 / 39 over 8 fields |
| arrival | 4 | waits, drops 25% | 0.621 / 0.613 | -0.8 [-2.4, +0.9] | 0.636 / 0.636 | +0.1 [-0.6, +0.7] | 1.959 / 1.990 | 0.09% / 0.12% | 84 / 66 over 8 fields |
| arrival | 4 | waits, drops 3 of 8 | 0.556 / 0.590 | +3.4 [+1.3, +5.6] | 0.571 / 0.601 | +3.0 [+1.4, +4.7] | 1.838 / 1.916 | 0.11% / 0.13% | 93 / 66 over 8 fields |
| arrival | 4 | waits, drops 4 of 8 | 0.499 / 0.531 | +3.2 [+1.4, +5.3] | 0.512 / 0.556 | +4.4 [+2.1, +6.9] | 1.723 / 1.796 | 0.08% / 0.11% | 98 / 68 over 8 fields |

- **The rule pays where data is dropped, under both timings.** With four
  captured relays that drop data it delivers 4 to 9 points more, early and
  late; with one, 3 to 4 (most intervals touch 0 with 8 seeds). The droppers
  that wait and then drop 3 or 4 of 8 by number cost the mesh 19 to 27 points
  with four captured, and the rule wins back 2 to 7 of them. Its effect does
  not fade by 239 s: `late` gains as much as `early`, under `timing="arrival"`
  too (design 71 §11's fear was tick-only). These are means over flows and
  seeds, so they do not say no single flow goes back to a dropper: with the
  rule on, about half of all packets still cross a captured radio, and that
  share does not rise late.
- **Where it costs, it costs little.** Four relays that drop only reports,
  under arrival timing: -1.3 [-2.1, -0.6] early, nothing late. Honest relays,
  tick timing: -0.8 to -0.9 late. The waiting 25% dropper with four captured,
  tick: -1.7 [-3.4, -0.2] early; with one, arrival: -0.9 [-1.6, -0.3] late.
  Every other interval holds 0.
- **Sends and loops.** The rule adds 0 to 0.08 radio sends per packet, a cost
  that follows the extra packets delivered, and loops stay under 0.25% of
  packets in every cell, counted from `Flow.hops`.
- **Alarms.** Sources name a captured radio in every attacked cell, and also
  many honest ones (30 to 107 pairs over 8 fields): under half delivered is
  common on these fields' poorer links, so most are true of the link, not
  false of the relay. In the `honest` arms, where every radio behaves, sources
  raise 49 to 72 pairs.

Run: `uv run --group sim python sim/scenarios/failing_fields.py [--seeds N]
[--mac-offset N] [--jobs N] [--timing tick|arrival ...] [--quick]`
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
"""End of the `late` window, s: design 71 §4's run to 240 s, shared with `delivery_rank_shadow.py`."""
ALARM_POLL_S = 1.0
"""How often each source's `driver.alarms()` is read, s; an alarm up for less may be missed."""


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
