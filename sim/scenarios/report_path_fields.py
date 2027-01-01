"""Report-path blame on the random fields: captured relays drop the delivery
reports of flows they do not carry. How often does a source whose reports come
back through one, and whose data does not, blame its honest first hop?

`report_path_blame.py` answers this on four radios and one flow. Design 46
§7.4 asks it of a larger field too, where the data's way and the way back
share hops and other flows cross the dropper. This is that.

**Setup.** `delivery_rank_shadow.py`'s fields (`build_field`): a signed mesh
with tracking on, the `COUNTS` busiest relays captured, `FLOWS` streams
between the others at `RATE_HZ`. Each field runs once per arm, on the same
flows and OGM schedule:

- `honest`: the captured relays behave. An alarm here is what the field's
  links raise on their own.
- `drops reports`: from `ONSET_S` they are `ReportDropper`s, which drop a
  flow's reports unless they carry that flow, and carry everything else.

**Each flow is classed** just before the onset by the two ways
(`Simulation.route_path`): `data` if its data crosses a captured relay,
`reports only` if its data does not and its reports do (the case asked about),
`neither`, or `broken` if either way had no route then. The class is the
onset's: the ways move after it, and "class held" below is the share of the
later reads that still gave it.

**What is measured**, per flow, from the onset to `END_S`: whether its
source's router raised `data_not_delivered` against the flow's first hop at
the onset, and how long after it (`driver.alarms()`, read every
`ALARM_POLL_S`, negative if it was already up); the share of those reads that
found the data crossing a captured relay, the reports crossing one, and the
flow still in its class; and the share of the data sent from
`MEASURE_FROM_S` to `MEASURE_TO_S` that arrived. A source with two flows
through one first hop has one alarm for both.

RESULTS

Seeds 0-19 on three draws of the OGM schedule (`--mac-offset` 0, 1000 and
2000), about 6.5 minutes each on two cores: draw 0 on ed646e8e, the others on
d8ca09be (draw 0 read the same on both). The three draws summed, so each cell
is 60 fields. `reports only` flows; "paired" counts the flows classed so in
both arms whose first hop was blamed with the dropper and not without it, and
the reverse:

| timing | captured | flows | blamed, honest / dropper | paired | median s to blame, dropper | reports via captured, dropper | data via captured, honest / dropper | delivered, honest / dropper |
|---|---|---|---|---|---|---|---|---|
| tick | 1 | 50 | 6 / 22 | 16 / 0 (3, 5, 8) | 15.0 to 17.0 | 0.56 to 0.63 | 0.17-0.24 / 0.21-0.23 | 0.80-0.88 / 0.81-0.89 |
| tick | 4 | 72 | 7 / 31 | 25 / 1 (3, 13, 9) | 15.0 to 19.5 | 0.55 to 0.66 | 0.37-0.42 / 0.38-0.44 | 0.83-0.86 / 0.86-0.88 |
| arrival | 1 | 57 | 3 / 9 | 6 / 0 (2, 1, 3) | 19.0 to 47.0 | 0.50 to 0.56 | 0.19-0.30 / 0.19-0.31 | 0.84-0.90 / 0.84-0.88 |
| arrival | 4 | 58 | 5 / 13 | 9 / 1 (4, 3, 2) | 11.0 to 15.0 | 0.56 to 0.71 | 0.53-0.60 / 0.51-0.59 | 0.79-0.89 / 0.76-0.89 |

- **The false alarm is real on the fields, and far rarer than on four
  radios.** The dropper has the honest first hop blamed in about a third of
  the flows whose reports alone cross it under tick timing (16 of 50 and 25
  of 72, paired), and about one in eight under arrival timing (6 of 57, 9 of
  58), where `report_path_blame.py` has it in every run. It comes later too:
  medians of 15 to 19 s after the onset, against 7 s there. Why arrival
  timing halves it is not traced.
- **The count moves with the OGM schedule**: 3, 13 and 9 flows on the three
  draws for tick with four captured. Quote the summed count, not one draw's.
- **The blamed flows, split out** (`split`): the `reports only` flows of
  each cell blamed only with the dropper (`newly`, the paired count above)
  against those it never had blamed (`unblamed`), three draws summed, each
  share a mean over flows, dropper / honest on the same flows:

  | timing | captured | group | flows | data via captured | reports via captured | class held | delivered |
  |---|---|---|---|---|---|---|---|
  | tick | 1 | newly | 16 | 0.19 / 0.13 | 0.74 / 0.74 | 0.64 / 0.66 | 0.89 / 0.91 |
  | tick | 1 | unblamed | 28 | 0.23 / 0.23 | 0.51 / 0.51 | 0.35 / 0.35 | 0.88 / 0.87 |
  | tick | 4 | newly | 25 | 0.38 / 0.31 | 0.76 / 0.70 | 0.44 / 0.46 | 0.88 / 0.86 |
  | tick | 4 | unblamed | 41 | 0.43 / 0.44 | 0.52 / 0.55 | 0.22 / 0.25 | 0.91 / 0.89 |
  | arrival | 1 | newly | 6 | 0.29 / 0.24 | 0.80 / 0.80 | 0.60 / 0.62 | 0.86 / 0.86 |
  | arrival | 1 | unblamed | 48 | 0.25 / 0.25 | 0.49 / 0.48 | 0.34 / 0.33 | 0.89 / 0.89 |
  | arrival | 4 | newly | 9 | 0.51 / 0.58 | 0.77 / 0.76 | 0.29 / 0.25 | 0.78 / 0.78 |
  | arrival | 4 | unblamed | 45 | 0.54 / 0.54 | 0.59 / 0.60 | 0.19 / 0.20 | 0.89 / 0.90 |

- **Why most are not blamed: two hypotheses, both consistent, not
  separated.** The class holds only 19% to 35% of the later reads for the
  unblamed flows, against 29% to 66% for the newly blamed. (1) The way back
  moves: an unblamed flow's reports cross a captured relay in 49% to 60% of
  the reads, a newly blamed one's in 74% to 80%, and reports that go round
  arrive. On four radios nothing else could carry them. (2) The data moves
  onto a captured relay, which then carries the flow and passes its reports
  (`ReportDropper.drops`), switching the attack off for it: in both arms,
  19% to 54% of these flows' data crosses a captured relay after the onset.
  Which one decides a given flow is not traced.
- **The false blame draws little data, if any, and no delivery.** The newly
  blamed flows send 0.05 to 0.07 more of their data through a captured relay
  than the same flows in the honest arm in three cells (tick with one and four
  captured, arrival with one), and 0.07 less in the fourth. Per draw the difference runs
  from -0.03 to +0.39 (tick, four captured, draw 0, three flows), so the
  small summed shift is not established either way. Delivery is within 0.02
  of the honest arm in every cell. So no red-team case is proposed: the false
  verdict is believed, and nothing measured here is lost by it. A larger
  draw, if there is one, needs more flows than 6 to 25 a cell to show.
- **Flows the dropper is on neither way of are untouched**: their first hops
  are blamed as often in both arms (6 to 16 in each arm and draw with one
  captured, 0 to 4 with four). With four captured, flows whose data crosses a
  captured relay have their first hop blamed more often with the droppers
  (32 to 38 of 89-93 flows a draw against 14, tick; 17 to 30 of 92-100
  against 8 to 16, arrival): another captured relay drops their reports, and
  that first hop may be captured or honest. This sweep does not split them.

**What it cannot say.** A source with two flows through one first hop has one
alarm for both, so a blamed flow may be its sibling's. Only the first hop at
the onset is watched: an alarm against a hop taken later is not counted.

Run: `uv run --group sim python sim/scenarios/report_path_fields.py [--seeds N]
[--mac-offset N] [--jobs N]`
"""

from __future__ import annotations

import dataclasses
import functools
import itertools
import statistics

from compromised_sweep import END_S, MEASURE_FROM_S, MEASURE_TO_S, ONSET_S, SEEDS
from delivery_rank_shadow import ARMS as ALL_ARMS
from delivery_rank_shadow import COUNTS, build_field
from wayfinder_sim.scenario import TIMINGS
from wayfinder_sim.sweep import arguments, run_over

ARMS = ("honest", "drops reports")
"""The arms of `delivery_rank_shadow.ARMS` run here."""
assert set(ARMS) <= set(ALL_ARMS)

CLASSES = ("reports only", "data", "neither", "broken")
"""Where a flow's two ways sat at the onset; see `classify`."""

ALARM_POLL_S = 0.5
"""How often each source's `driver.alarms()` is read, s."""


def classify(
    data: tuple[str, ...] | None,
    back: tuple[str, ...] | None,
    captured: frozenset[str],
) -> str:
    """One of `CLASSES`, from the flow's data path and its reports' path back."""
    if data is None or back is None:
        return "broken"
    if captured & set(data[1:-1]):
        return "data"
    if captured & set(back[1:-1]):
        return "reports only"
    return "neither"


@dataclasses.dataclass(frozen=True)
class FlowRun:
    """One flow of one field under one arm."""

    flow: tuple[str, str]
    cls: str
    """One of `CLASSES`."""
    first_hop: str | None
    """The source's next hop for the flow at the onset, `None` if it had none."""
    blamed_after_s: float | None
    """Seconds from the onset to when the source's alarm against `first_hop`
    was first seen, negative if it was up already, `None` if never."""
    via_captured: float
    """Share of the reads from the onset in which the data crossed a captured
    relay (at a constant rate, the share of the data sent that way)."""
    back_via_captured: float
    """The same for the way the flow's reports come back."""
    held: float
    """Share of those reads in which `classify` still gave `cls`: the class is
    the onset's, and the ways move after it."""
    after: float
    """Share of the data sent from `MEASURE_FROM_S` to `MEASURE_TO_S` that
    arrived."""


@dataclasses.dataclass(frozen=True)
class Run:
    """One field under one cell."""

    count: int
    arm: str
    timing: str
    seed: int
    captured: tuple[str, ...]
    flows: tuple[FlowRun, ...]


def run_one(
    count: int, arm: str, timing: str, seed: int, *, mac_offset: int = 0
) -> Run:
    """Run `seed`'s field in one cell."""
    sim, captured, flows, streams = build_field(
        seed, count, arm, mac_seed=seed + mac_offset, until_s=END_S, timing=timing
    )
    caught = frozenset(captured)
    sim.run(until_s=ONSET_S - ALARM_POLL_S)
    ways = [(sim.route_path(a, b), sim.route_path(b, a)) for a, b in flows]
    classes = [classify(data, back, caught) for data, back in ways]
    hops = [data[1] if data else None for data, _ in ways]
    macs = [None if h is None else str(sim.mac(h)) for h in hops]
    blamed: list[float | None] = [None] * len(flows)
    crossed = [0] * len(flows)
    back_crossed = [0] * len(flows)
    held = [0] * len(flows)
    samples = 0
    while sim.env.now / 1000.0 < END_S - 1e-9:
        now_s = sim.env.now / 1000.0
        for i, (src, _) in enumerate(flows):
            if (
                blamed[i] is None
                and ("data_not_delivered", macs[i]) in sim.driver(src).alarms()
            ):
                blamed[i] = now_s - ONSET_S
        if ONSET_S <= now_s < MEASURE_TO_S:
            samples += 1
            for i, (a, b) in enumerate(flows):
                path = sim.route_path(a, b)
                crossed[i] += bool(path and caught & set(path[1:-1]))
                back = sim.route_path(b, a)
                back_crossed[i] += bool(back and caught & set(back[1:-1]))
                held[i] += classify(path, back, caught) == classes[i]
        sim.run(until_s=min(now_s + ALARM_POLL_S, END_S))
    return Run(
        count=count,
        arm=arm,
        timing=timing,
        seed=seed,
        captured=captured,
        flows=tuple(
            FlowRun(
                flow=flow,
                cls=cls,
                first_hop=hop,
                blamed_after_s=b,
                via_captured=c / samples,
                back_via_captured=k / samples,
                held=h / samples,
                after=stream.delivery_ratio(MEASURE_FROM_S, MEASURE_TO_S) or 0.0,
            )
            for flow, cls, hop, b, c, k, h, stream in zip(
                flows,
                classes,
                hops,
                blamed,
                crossed,
                back_crossed,
                held,
                streams,
                strict=True,
            )
        ),
    )


def _cell(key: tuple[int, str, str, int], **kw) -> list[Run]:
    return [run_one(*key, **kw)]


def table(runs: list[Run]) -> str:
    """One row per cell and class of flow."""
    by: dict[tuple[str, int, str, str], list[FlowRun]] = {}
    for r in runs:
        for f in r.flows:
            by.setdefault((r.timing, r.count, r.arm, f.cls), []).append(f)
    rows = [
        (
            "| timing | captured | arm | class | flows | first hop blamed "
            "| median s to blame | ever via captured | share via captured "
            "| reports via captured | delivered |"
        ),
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for timing, count, arm, cls in itertools.product(TIMINGS, COUNTS, ARMS, CLASSES):
        cell = by.get((timing, count, arm, cls))
        if not cell:
            continue
        times = [f.blamed_after_s for f in cell if f.blamed_after_s is not None]
        median = f"{statistics.median(times):.1f}" if times else "-"
        rows.append(
            f"| {timing} | {count} | {arm} | {cls} | {len(cell)} "
            f"| {len(times)} | {median} "
            f"| {sum(f.via_captured > 0 for f in cell)} "
            f"| {statistics.fmean(f.via_captured for f in cell):.3f} "
            f"| {statistics.fmean(f.back_via_captured for f in cell):.3f} "
            f"| {statistics.fmean(f.after for f in cell):.3f} |"
        )
    return "\n".join(rows)


def paired(runs: list[Run]) -> str:
    """For each cell, the `reports only` flows (classed so in both arms) whose
    first hop was blamed with the dropper and not without it, and the reverse."""
    honest = {
        (r.timing, r.count, r.seed, f.flow): f
        for r in runs
        if r.arm == "honest"
        for f in r.flows
    }
    out: dict[tuple[str, int], list[int]] = {}
    for r in runs:
        if r.arm != "drops reports":
            continue
        for f in r.flows:
            h = honest.get((r.timing, r.count, r.seed, f.flow))
            if h is None or f.cls != "reports only" or h.cls != "reports only":
                continue
            counts = out.setdefault((r.timing, r.count), [0, 0, 0])
            counts[0] += 1
            counts[1] += f.blamed_after_s is not None and h.blamed_after_s is None
            counts[2] += h.blamed_after_s is not None and f.blamed_after_s is None
    return "\n".join(
        f"{timing}, {count} captured: of {n} reports-only flows, "
        f"{only_dropper} blamed only with the dropper, {only_honest} only without"
        for (timing, count), (n, only_dropper, only_honest) in sorted(out.items())
    )


def split(runs: list[Run]) -> str:
    """For each cell, the `reports only` flows (classed so in both arms) split
    by blame: blamed only with the dropper (`newly`), and never blamed with it
    (`unblamed`). Each group's means, dropper / honest on the same flows: data
    via captured, reports via captured, class held, delivered."""
    honest = {
        (r.timing, r.count, r.seed, f.flow): f
        for r in runs
        if r.arm == "honest"
        for f in r.flows
    }
    groups: dict[tuple[str, int, str], list[tuple[FlowRun, FlowRun]]] = {}
    for r in runs:
        if r.arm != "drops reports":
            continue
        for f in r.flows:
            h = honest.get((r.timing, r.count, r.seed, f.flow))
            if h is None or f.cls != "reports only" or h.cls != "reports only":
                continue
            if f.blamed_after_s is not None and h.blamed_after_s is None:
                group = "newly"
            elif f.blamed_after_s is None:
                group = "unblamed"
            else:
                continue
            groups.setdefault((r.timing, r.count, group), []).append((f, h))

    def pair(pairs, field):
        d = statistics.fmean(getattr(f, field) for f, _ in pairs)
        h = statistics.fmean(getattr(h, field) for _, h in pairs)
        return f"{d:.2f} / {h:.2f}"

    rows = [
        (
            "| timing | captured | group | flows | data via captured "
            "| reports via captured | class held | delivered |"
        ),
        "|---|---|---|---|---|---|---|---|",
    ]
    for (timing, count, group), pairs in sorted(groups.items()):
        rows.append(
            f"| {timing} | {count} | {group} | {len(pairs)} "
            f"| {pair(pairs, 'via_captured')} "
            f"| {pair(pairs, 'back_via_captured')} "
            f"| {pair(pairs, 'held')} | {pair(pairs, 'after')} |"
        )
    return "\n".join(rows)


def main() -> None:
    parser = arguments(__doc__, seeds=len(SEEDS), export=False)
    parser.add_argument("--timing", choices=TIMINGS, nargs="+", default=TIMINGS)
    args = parser.parse_args()
    keys = list(itertools.product(COUNTS, ARMS, args.timing, range(args.seeds)))
    runs, _ = run_over(
        functools.partial(_cell, mac_offset=args.mac_offset), keys, jobs=args.jobs
    )
    print(table(runs))
    print()
    print(paired(runs))
    print()
    print(split(runs))


if __name__ == "__main__":
    main()
