"""Design 46's delivery ledger, judged over the simulator's own traces: does it
flag a captured relay that drops data, and does it stay quiet on honest
fields? The numbers in design 46 §3.5 come from this script.

Two populations, replayed through `wayfinder_sim.delivery.judge`:

- **Attack.** `selective_forwarding.py`'s twelve-radio authenticated grid,
  team → HQ at 10 pkt/s, the relay carrying it captured at t = 40 s, every
  behaviour on every seed of `ATTACK_SEEDS`. Reported: how long after the
  onset the alarm first rose against the captured first hop, and every alarm
  raised against any other first hop.
- **Honest fields.** `reroute_sweep.py`'s drawn fields and flow pick over
  `FIELD_SEEDS`, streamed at 5 pkt/s from 20 s to 100 s with adverts only and
  nothing failed. Reported: windows whose own ratio fell under the alarm
  threshold, alarms, and whether the field delivered at least 90% overall.
  The reference assumes that every report gets back. So each field is also run
  with tracking on, and the source's own router is read every `SAMPLE_MS`: its
  reports cross the same lossy links as the data.

Design 46's figures were measured on one OGM schedule. The attack's, on four
drawn ones (`--mac-offset` 0, 1000, 5000, 9000; 40 runs of each behaviour): the
selective forwarder is flagged on every run, 1.8 to 9.4 s after the onset
(median 7.1), the grayhole on every run, 3.5 to 26.6 s (median 8.1), and the
blackhole on 22: on the rest it was handed too little to judge. No other first
hop was alarmed in the 160 runs. Design 46 has the grayhole at 12.7 s at worst.

The honest fields', on two drawn ones (`--mac-offset` 0 and 1000): 45 and 76 of
about 1,905 windows were low, on 13 and 10 of 39 fields; the reference alarmed
on 6 and 7 and the router on 8 and 7 (design 46: 4). No field that delivered at
least 90% was alarmed by either, on either draw.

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
from reroute_sweep import RANGES, STREAM_START_S, FlowPick, pick_flow
from reroute_sweep import RATE_HZ as FIELD_RATE_HZ
from selective_forwarding import ATTACK_AT_S, BEHAVIOURS, run_attack
from wayfinder_sim import delivery
from wayfinder_sim.randomise import FieldDraw, draw_field
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.traffic import Flow

ATTACK_SEEDS = tuple(range(10))
FIELD_SEEDS = tuple(range(40))
FIELD_HEALTHY = 0.9
SAMPLE_MS = 100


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
    router_delivered: float
    """Of the same stream with tracking on, whose reports are traffic too."""
    router_alarmed: frozenset[str]


def attack(
    seeds: Sequence[int] = ATTACK_SEEDS, *, mac_offset: int = 0
) -> list[AttackResult]:
    out = []
    for behaviour in BEHAVIOURS:
        for seed in seeds:
            run = run_attack(behaviour, seed, mac_seed=seed + mac_offset)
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


def honest_fields(
    seeds: Sequence[int] = FIELD_SEEDS, *, mac_offset: int = 0
) -> list[FieldResult]:
    out = []
    for seed in seeds:
        draw = draw_field(seed, RANGES)
        mac_seed = seed + mac_offset
        pick = pick_flow(draw, mac_seed=mac_seed)
        if pick is None:
            continue
        flow, _ = stream_field(draw, pick, track_data=False, mac_seed=mac_seed)
        tracked, router_alarmed = stream_field(
            draw, pick, track_data=True, mac_seed=mac_seed
        )
        ledger = delivery.judge(flow)
        out.append(
            FieldResult(
                seed,
                flow.delivery_ratio() or 0.0,
                len(ledger.low_windows()),
                len(ledger.windows),
                frozenset(ledger.alarmed()),
                tracked.delivery_ratio() or 0.0,
                router_alarmed,
            )
        )
    return out


def stream_field(
    draw: FieldDraw, pick: FlowPick, *, track_data: bool, mac_seed: int
) -> tuple[Flow, frozenset[str]]:
    """Stream `pick`'s pair over `draw`. Returns the stream, and the first hops
    whose ratio the source's own router put under the alarm threshold."""
    sim = draw.build_simulation(
        keepalive_ms=None, track_data=track_data, mac_seed=mac_seed
    )
    flow = sim.stream(
        pick.src,
        pick.dst,
        rate_hz=FIELD_RATE_HZ,
        start_s=STREAM_START_S,
        duration_s=FIELD_END_S - STREAM_START_S,
    )
    names = {bytes(sim.mac(n).bytes): n for n in sim.node_names}
    alarmed: set[str] = set()

    def sample(sim: Simulation) -> int:
        alarmed.update(
            names[bytes(hop.bytes)]
            for _, hop, ratio, judged in sim.driver(pick.src).delivery_ratios()
            if ratio is not None
            and ratio < delivery.ALARM_BELOW
            and judged >= delivery.ALARM_MIN_JUDGED
        )
        return len(alarmed)

    if track_data:
        sim.record("alarmed", sample)
    sim.run(until_s=FIELD_END_S, sample_interval_ms=SAMPLE_MS)
    return flow, frozenset(alarmed)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true", help="3 seeds of each")
    parser.add_argument(
        "--mac-offset",
        type=int,
        default=0,
        help="draw every seed's OGM schedule from seed + this, with the rest unchanged",
    )
    args = parser.parse_args(argv)
    a_seeds = ATTACK_SEEDS[:3] if args.quick else ATTACK_SEEDS
    f_seeds = FIELD_SEEDS[:3] if args.quick else FIELD_SEEDS

    print("attack: behaviour, seed, captured, flagged after (s), other alarms")
    for r in attack(a_seeds, mac_offset=args.mac_offset):
        flagged = "-" if r.flagged_after_s is None else f"{r.flagged_after_s:.1f}"
        others = ",".join(sorted(r.other_alarms)) or "-"
        print(
            f"  {r.behaviour:22} {r.seed:2} {r.captured:4} {flagged:>6} "
            f"{others}  ({r.windows} windows)"
        )

    fields = honest_fields(f_seeds, mac_offset=args.mac_offset)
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
    healthy = [f for f in fields if f.router_delivered >= FIELD_HEALTHY]
    print("the router itself, on the same fields, its reports as lossy as its data:")
    print(f"  fields alarmed: {sum(1 for f in fields if f.router_alarmed)}")
    print(
        f"  fields delivering >= {FIELD_HEALTHY:.0%}: {len(healthy)}, "
        f"alarmed: {sum(1 for f in healthy if f.router_alarmed)}"
    )
    for f in fields:
        if f.low_windows or f.alarmed or f.router_alarmed:
            print(
                f"    seed {f.seed:2}: delivered {f.delivered:.3f}, "
                f"{f.low_windows}/{f.windows} low, alarmed {sorted(f.alarmed)}; "
                f"router: delivered {f.router_delivered:.3f}, "
                f"alarmed {sorted(f.router_alarmed)}"
            )


if __name__ == "__main__":
    main()
