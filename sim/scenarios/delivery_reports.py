"""Design 46's delivery ledger, judged over the simulator's own traces: does it
flag a captured relay that drops data, and does it stay quiet on honest
fields? The numbers in design 46 §3.5 come from this script.

Two populations, both replayed through `wayfinder_sim.delivery.judge`:

- **Attack.** `selective_forwarding.py`'s twelve-radio authenticated grid,
  team → HQ at 10 pkt/s, the relay carrying it captured at t = 40 s, every
  behaviour on every seed of `ATTACK_SEEDS`. Reported: how long after the
  onset the alarm first rose against the captured first hop, and every alarm
  raised against any other first hop.
- **Honest fields.** `reroute_sweep.py`'s drawn fields and flow pick over
  `FIELD_SEEDS`, streamed at 5 pkt/s from 20 s to 100 s with adverts only and
  nothing failed. Reported: windows whose own ratio fell under the alarm
  threshold, alarms, and whether the field delivered at least 90% overall.

The simulator's insider only drops. It does not forward header-only frames or
replay reports, which design 46's end-to-end tags exist to refuse; nothing
here measures those.

Run: `uv run --group sim python sim/scenarios/delivery_reports.py [--quick]`
"""

from __future__ import annotations

import argparse
import dataclasses
from collections.abc import Sequence

from reroute_sweep import END_S as FIELD_END_S
from reroute_sweep import RANGES, STREAM_START_S, pick_flow
from reroute_sweep import RATE_HZ as FIELD_RATE_HZ
from selective_forwarding import ATTACK_AT_S, BEHAVIOURS, run_attack
from wayfinder_sim import delivery
from wayfinder_sim.randomise import draw_field

ATTACK_SEEDS = tuple(range(10))
FIELD_SEEDS = tuple(range(40))
FIELD_HEALTHY = 0.9


@dataclasses.dataclass(frozen=True)
class AttackResult:
    behaviour: str
    seed: int
    captured: str
    flagged_after_s: float | None
    """Seconds from the onset to the first alarm against the captured first
    hop, or `None`."""
    other_alarms: frozenset[str]
    """First hops other than the captured one that were ever alarmed."""
    windows: int


@dataclasses.dataclass(frozen=True)
class FieldResult:
    seed: int
    delivered: float
    low_windows: int
    windows: int
    alarmed: frozenset[str]


def attack(seeds: Sequence[int] = ATTACK_SEEDS) -> list[AttackResult]:
    out = []
    for behaviour in BEHAVIOURS:
        for seed in seeds:
            run = run_attack(behaviour, seed)
            ledger = delivery.judge(run.flow)
            raised = ledger.first_alarm(run.captured, after_s=ATTACK_AT_S)
            out.append(
                AttackResult(
                    behaviour,
                    seed,
                    run.captured,
                    None if raised is None else raised - ATTACK_AT_S,
                    frozenset(ledger.alarmed() - {run.captured}),
                    len(ledger.windows),
                )
            )
    return out


def honest_fields(seeds: Sequence[int] = FIELD_SEEDS) -> list[FieldResult]:
    out = []
    for seed in seeds:
        draw = draw_field(seed, RANGES)
        pick = pick_flow(draw)
        if pick is None:
            continue
        sim = draw.build_simulation(keepalive_ms=None)
        flow = sim.stream(
            pick.src,
            pick.dst,
            rate_hz=FIELD_RATE_HZ,
            start_s=STREAM_START_S,
            duration_s=FIELD_END_S - STREAM_START_S,
        )
        sim.run(until_s=FIELD_END_S)
        ledger = delivery.judge(flow)
        out.append(
            FieldResult(
                seed,
                flow.delivery_ratio() or 0.0,
                len(ledger.low_windows()),
                len(ledger.windows),
                frozenset(ledger.alarmed()),
            )
        )
    return out


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true", help="3 seeds of each")
    args = parser.parse_args(argv)
    a_seeds = ATTACK_SEEDS[:3] if args.quick else ATTACK_SEEDS
    f_seeds = FIELD_SEEDS[:3] if args.quick else FIELD_SEEDS

    print("attack: behaviour, seed, captured, flagged after (s), other alarms")
    for r in attack(a_seeds):
        flagged = "-" if r.flagged_after_s is None else f"{r.flagged_after_s:.1f}"
        others = ",".join(sorted(r.other_alarms)) or "-"
        print(
            f"  {r.behaviour:22} {r.seed:2} {r.captured:4} {flagged:>6} "
            f"{others}  ({r.windows} windows)"
        )

    fields = honest_fields(f_seeds)
    low = sum(f.low_windows for f in fields)
    total = sum(f.windows for f in fields)
    print(f"honest fields: {len(fields)} usable of {len(f_seeds)} seeds")
    print(f"  windows under {delivery.ALARM_BELOW}: {low} of {total}")
    print(f"  fields with such a window: {sum(1 for f in fields if f.low_windows)}")
    print(f"  fields alarmed: {sum(1 for f in fields if f.alarmed)}")
    healthy = [f for f in fields if f.delivered >= FIELD_HEALTHY]
    print(
        f"  fields delivering >= {FIELD_HEALTHY:.0%}: {len(healthy)}, "
        f"of which with a low window: {sum(1 for f in healthy if f.low_windows)}, "
        f"alarmed: {sum(1 for f in healthy if f.alarmed)}"
    )
    for f in fields:
        if f.low_windows or f.alarmed:
            print(
                f"    seed {f.seed:2}: delivered {f.delivered:.3f}, "
                f"{f.low_windows}/{f.windows} low, alarmed {sorted(f.alarmed)}"
            )


if __name__ == "__main__":
    main()
