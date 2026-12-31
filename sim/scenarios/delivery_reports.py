"""Design 46's delivery ledger, judged over the simulator's own traces: does it
flag a captured relay that drops data, and does it stay quiet on honest
fields? The numbers in design 46 §3.5 come from this script.

Two populations, replayed through `wayfinder_sim.delivery.judge`, and one judged
by the real router alone:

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
  with tracking on, and the source's own alarms (`driver.alarms()`) are read
  every `SAMPLE_MS`: its reports cross the same lossy links as the data.

- **Junk.** The attack again, with tracking on and the captured relay sending
  data on with its payload zeroed or stripped, signed for the next hop with its
  own key. The source's own alarms are read every `SAMPLE_MS`, and so is
  every node's route to HQ.
- **Replays.** The same, with the captured relay sending recorded data and
  reports again after the onset, at the stream's rate (`REPLAY_ARMS`).

Design 46's figures were measured on one OGM schedule. The figures below are
from 2257e3db, a router that applies design 71's rule: with tracking on, the
source leaves a first hop its reports call failing.

The attack, judged by the reference over traces with tracking off, on four
drawn schedules (`--mac-offset` 0, 1000, 5000, 9000; 40 runs of each behaviour,
remeasured on c4ca1303, where the first three draws give 2257e3db's figures):
the selective forwarder is flagged on every judged run, 3.3 to 14.6 s after the
onset (median 7.1), the grayhole on every judged run, 3.6 to 26.1 s (median
8.0), and the blackhole on 24: on the rest it was handed too little to judge.
No other first hop was alarmed in the 158 judged runs. Design 46 has the
grayhole at 12.7 s at worst. On `--mac-offset 9000` seed 8 leaves the two
droppers unjudged (`Unjudged`, wf-6pp7): the route at `PICK_AT_S` is a 2 s blip
through n22, the stream goes by n12 before and after it, and n22 is handed none
of it once captured.

The honest fields', on two drawn ones (`--mac-offset` 0 and 1000): 36 and 38 of
about 1,885 windows were low, on 8 of 39 fields each; the reference alarmed on
3 and 2 and the router on 3 and 3 (design 46: 4). No field that delivered at
least 90% was alarmed by either, on either draw. An older router gave 45 and 76
low windows and 6-8 alarmed fields on the same draws; which change since moved
them was not measured.

Junk gains the relay nothing over dropping, on four draws (`--mac-offset` 0,
1000, 5000, 9000; 40 runs of each arm, this signed grid only). The source's
router raised `data_not_delivered` against the captured hop on every run, and then
sent the stream another way:

| arm | flagged after the onset, median (range) | delivered, median (range) |
| --- | --- | --- |
| dropped | 5.8 s (3.3-12.9) | 0.94 (0.16-0.97) |
| payload zeroed | 6.5 s (3.2-9.9) | 0.94 (0.01-0.98) |
| payload stripped | 6.5 s (3.2-9.9) | 0.94 (0.01-0.98) |

On 13, 9 and 9 of the 40 runs it also raised `data_not_delivered` against
another first hop, always n13 or n22, the source's other first hops. That is
the rule's second alarm, not an honest hop blamed: on every one of those runs,
on all four draws, the alarmed hop's own route to HQ ran through the captured
relay at some sample in the `CROSSED_BEFORE_S` (10 s) before its alarm
(`InsiderResult.unexplained` is empty). Before design 71 the source stayed
on the captured hop and delivered a median 0.40 to 0.46 in every dropping arm.
On an open mesh there is no tag to fail, and junk reads as delivered
(`sim/tests/test_junk_forwarding.py`, design 46 §4.2).

Replays do not hide a dropper, on the same 40 runs of each arm:

| arm | flagged after the onset, median (range) | delivered, median (range) |
| --- | --- | --- |
| relayed, all replayed | never | 1.00 (0.99-1.00) |
| dropped, reports replayed | 7.2 s (3.3-12.1) | 0.92 (0.18-0.97) |
| dropped, all replayed | 6.2 s (3.1-11.1) | 0.93 (0.14-0.98) |

The second alarm, on n13 or n22, rose on 8 and 8 of the 40 dropping runs, each
time on a hop that had routed through the dropper in the 10 s before, and on
none with the relay honest.

That is within one boot of the source, whose flow HQ is counting. What a replay
can do is hold HQ's 32 rows for sources that have gone quiet, and then a source
that starts reads an honest hop as failing (design 46 §4.4). That, and a
recording from before the source rebooted, are in `sim/tests/test_replay.py`.

Run: `uv run --group sim python sim/scenarios/delivery_reports.py [--quick]`
"""

from __future__ import annotations

import argparse
import dataclasses
from collections.abc import Sequence

from captured_device import HQ, TEAM, build_simulation
from reroute_sweep import END_S as FIELD_END_S
from reroute_sweep import RANGES, STREAM_START_S, FlowPick, pick_flow
from reroute_sweep import RATE_HZ as FIELD_RATE_HZ
from selective_forwarding import (
    ATTACK_AT_S,
    BEHAVIOURS,
    PICK_AT_S,
    Unjudged,
    run_attack,
)
from selective_forwarding import END_S as ATTACK_END_S
from selective_forwarding import RATE_HZ as ATTACK_RATE_HZ
from selective_forwarding import STREAM_START_S as ATTACK_STREAM_START_S
from wayfinder_sim import delivery, forge
from wayfinder_sim.insider import Insider
from wayfinder_sim.randomise import FieldDraw, draw_field
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.traffic import Flow

ATTACK_SEEDS = tuple(range(10))
FIELD_SEEDS = tuple(range(40))
FIELD_HEALTHY = 0.9
SAMPLE_MS = 100
CROSSED_BEFORE_S = 10.0
JUNK_ARMS = {
    "dropped": Insider.selective_forwarding(),
    "payload zeroed": Insider.junk_forwarding(),
    "payload stripped": Insider.junk_forwarding(strip=True),
}


REPLAY_ARMS: dict[str, tuple[Insider | None, frozenset[int]]] = {
    "relayed, all replayed": (
        None,
        frozenset({forge.PACKET_UNICAST_TRACKED, forge.PACKET_DELIVERY_REPORT}),
    ),
    "dropped, reports replayed": (
        Insider.selective_forwarding(),
        frozenset({forge.PACKET_DELIVERY_REPORT}),
    ),
    "dropped, all replayed": (
        Insider.selective_forwarding(),
        frozenset({forge.PACKET_UNICAST_TRACKED, forge.PACKET_DELIVERY_REPORT}),
    ),
}
"""What the captured relay does with live data, and which packet types it sends
again: data it relayed before the onset, and reports handed to the source."""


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
            try:
                run = run_attack(behaviour, seed, mac_seed=seed + mac_offset)
            except Unjudged as e:
                print(f"  {behaviour}: unjudged, {e}")
                continue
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
    the source's own router raised `data_not_delivered` against."""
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
    alarmed = record_alarms(sim, pick.src) if track_data else {}
    sim.run(until_s=FIELD_END_S, sample_interval_ms=SAMPLE_MS)
    return flow, frozenset(alarmed)


def record_alarms(sim: Simulation, src: str) -> dict[str, float]:
    """Read `src`'s own router at every sample from here on. The returned dict
    fills, as the simulation runs, with each first hop it raised
    `data_not_delivered` against (`driver.alarms()`) and when it first did. An
    alarm up for less than a sample may be missed."""
    names = {str(sim.mac(n)): n for n in sim.node_names}
    alarmed: dict[str, float] = {}

    def sample(sim: Simulation) -> int:
        for kind, subject in sim.driver(src).alarms():
            if kind == "data_not_delivered" and str(subject) in names:
                alarmed.setdefault(names[str(subject)], sim.env.now / 1000.0)
        return len(alarmed)

    sim.record("alarmed", sample)
    return alarmed


def record_crossings(sim: Simulation, via: str, dst: str) -> dict[str, list[float]]:
    """Every sample from here on at which each node's own route to `dst`
    (`Simulation.route_path`) ran through `via`."""
    crossed: dict[str, list[float]] = {n: [] for n in sim.node_names}

    def sample(sim: Simulation) -> int:
        now = sim.env.now / 1000.0
        for n in sim.node_names:
            path = sim.route_path(n, dst)
            if n != via and path is not None and via in path:
                crossed[n].append(now)
        return 0

    sim.record("crossed", sample)
    return crossed


@dataclasses.dataclass(frozen=True)
class InsiderResult:
    arm: str
    seed: int
    delivered: float
    """After the onset."""
    flagged_after_s: float | None
    """Seconds from the onset to the source's own router putting the captured
    first hop's `data_not_delivered` alarm, or `None`."""
    other_alarms: frozenset[str]
    unexplained: frozenset[str]
    """Of `other_alarms`, the hops whose own route to HQ did not run through the
    captured relay in the `CROSSED_BEFORE_S` before their alarm."""


def junk_attack(
    seeds: Sequence[int] = ATTACK_SEEDS, *, mac_offset: int = 0
) -> list[InsiderResult]:
    """`selective_forwarding.py`'s attack with tracking on, judged by the
    source's router instead of the reference, which cannot tell junk from a
    drop."""
    return [
        insider_run(arm, seed, insider, mac_seed=seed + mac_offset)
        for arm, insider in JUNK_ARMS.items()
        for seed in seeds
    ]


def replay_attack(
    seeds: Sequence[int] = ATTACK_SEEDS, *, mac_offset: int = 0
) -> list[InsiderResult]:
    """The same attack by a relay that also sends its recording again, in order
    and over and over, at the stream's own rate."""
    return [
        insider_run(arm, seed, insider, replays=replays, mac_seed=seed + mac_offset)
        for arm, (insider, replays) in REPLAY_ARMS.items()
        for seed in seeds
    ]


def insider_run(
    arm: str,
    seed: int,
    insider: Insider | None,
    *,
    replays: frozenset[int] = frozenset(),
    mac_seed: int,
) -> InsiderResult:
    """Run `seed`'s grid with the relay carrying the stream captured at
    `ATTACK_AT_S`, behaving as `insider` and replaying what it recorded before
    then of the packet types `replays`."""
    sim = build_simulation(seed, joiners=False, mac_seed=mac_seed, track_data=True)
    tap = sim.wiretap("-".join(sim.node_names))
    flow = sim.stream(
        TEAM,
        HQ,
        rate_hz=ATTACK_RATE_HZ,
        start_s=ATTACK_STREAM_START_S,
        duration_s=ATTACK_END_S - ATTACK_STREAM_START_S,
    )
    sim.run(until_s=PICK_AT_S)
    route = sim.route_path(TEAM, HQ)
    if route is None or len(route) < 3:
        raise RuntimeError(f"seed {seed}: no multi-hop route: {route}")
    captured = route[1]
    alarmed = record_alarms(sim, TEAM)
    crossed = record_crossings(sim, captured, HQ)
    if insider is not None:
        sim.misbehave(captured, insider, at_s=ATTACK_AT_S)
    sim.run(until_s=ATTACK_AT_S, sample_interval_ms=SAMPLE_MS)
    if replays:
        # Reports often come back through another relay, so it also records
        # those handed to the source, as if always in earshot: the worst case.
        relay, source = sim.mac(captured), sim.mac(TEAM)
        recording = [
            f.raw
            for f in tap.frames
            if f.packet_type in replays and (f.src == relay or f.dst == source)
        ]
        if not recording:
            raise RuntimeError(f"seed {seed}: {captured} recorded nothing to replay")
        for i in range(int((ATTACK_END_S - ATTACK_AT_S) * ATTACK_RATE_HZ)):
            at_s = ATTACK_AT_S + i / ATTACK_RATE_HZ
            sim.replay(captured, recording[i % len(recording)], at_s=at_s)
    sim.run(until_s=ATTACK_END_S, sample_interval_ms=SAMPLE_MS)
    touched = sim.insider_drops(captured) + sim.insider_junked(captured)
    if insider is not None and not touched:
        raise RuntimeError(f"seed {seed}: {arm} touched nothing")
    if replays and not sim.insider_replayed(captured):
        raise RuntimeError(f"seed {seed}: {arm} replayed nothing")
    raised = alarmed.pop(captured, None)
    if raised is not None and raised < ATTACK_AT_S:
        raise RuntimeError(f"seed {seed}: alarmed before the onset")
    return InsiderResult(
        arm,
        seed,
        flow.delivery_ratio(ATTACK_AT_S, ATTACK_END_S - 1.0) or 0.0,
        None if raised is None else raised - ATTACK_AT_S,
        frozenset(alarmed),
        frozenset(
            hop
            for hop, at_s in alarmed.items()
            if not any(at_s - CROSSED_BEFORE_S <= t < at_s for t in crossed[hop])
        ),
    )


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

    print("junk and replays, judged by the source's router:")
    print("  arm, seed, delivered, flagged (s), other alarms, of them unexplained")
    for j in [
        *junk_attack(a_seeds, mac_offset=args.mac_offset),
        *replay_attack(a_seeds, mac_offset=args.mac_offset),
    ]:
        flagged = "-" if j.flagged_after_s is None else f"{j.flagged_after_s:.1f}"
        others = ",".join(sorted(j.other_alarms)) or "-"
        unexplained = ",".join(sorted(j.unexplained)) or "-"
        print(
            f"  {j.arm:22} {j.seed:2} {j.delivered:.3f} {flagged:>6} {others} "
            f"{unexplained}"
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
