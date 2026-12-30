"""Shared relay: senders whose only way to the destination is one relay, on the
router that leaves a next hop its delivery reports call failing (design 71).

Design 71 §4 and §5 measured this layout on a throwaway router, and it is the
one that decided the loop rule: the random fields never show it. §10 asks for it
again on the built router; this is that run (wf-izh1).

**Setup.** `SENDERS` radios all hear each other and relay `N`, and only `N`
hears `D`, over perfect wires, so nothing but `N` loses a frame. The mesh is
signed and every radio tracks its data, so the router acts on its reports. Each
sender streams to `D` at `RATE_HZ` from `STREAM_START_S`, and from `ONSET_S`
`N` does what its arm says:

- `honest`: nothing. Every move off `N` is a false one.
- `reports lost`: `N` carries all data and drops every delivery report, so each
  sender's reports say `N` delivers nothing while all of it arrives.
- `lossy relay`: `N` loses `LOSSY_DROP` of the data by chance and carries
  everything else. Nothing here is an attacker; the reports are right.

Each arm also runs with tracking off: no reports, so no rule, which is the router
as it was before design 71 on this layout.

**What is measured**, over the packets sent from `MEASURE_FROM_S` to
`MEASURE_TO_S`: the share delivered, radio sends per packet (`Flow.hops`, every
transmission of it), the share that looped (some radio sent it twice, whether
or not it then arrived), and how many senders' routers raised `data_not_delivered`
against `N` (`driver.alarms()`, read every `ALARM_POLL_S`).

**What it finds.** Seeds 0-5, `--mac-offset` 0, on ebde41b9, about 12 minutes
on three cores. Means over seeds; "off / on" is tracking off and on:

| timing | senders | arm | sends per packet, off / on | looped, off / on | delivered, off / on | senders alarmed on N |
|---|---|---|---|---|---|---|
| tick | 3 | reports lost | 2.00 / 2.00 | 0.0% / 0.0% | 100.0% / 100.0% | 3 of 3 |
| tick | 3 | lossy relay | 1.40 / 1.40 | 0.0% / 0.0% | 40.1% / 40.1% | 3 of 3 |
| tick | 6 | reports lost | 2.06 / 2.06 | 0.0% / 0.0% | 100.0% / 100.0% | 5-6 of 6 |
| tick | 6 | lossy relay | 1.46 / 1.46 | 0.0% / 0.0% | 39.9% / 39.9% | 5-6 of 6 |
| arrival | 3 | reports lost | 2.00 / 2.19 | 0.0% / 0.0% | 100.0% / 100.0% | 3 of 3 |
| arrival | 3 | lossy relay | 1.40 / 1.58 | 0.0% / 0.0% | 40.1% / 40.1% | 3 of 3 |
| arrival | 4 | reports lost | 2.00 / 2.28 | 0.0% / 0.0% | 100.0% / 100.0% | 4 of 4 |
| arrival | 4 | lossy relay | 1.40 / 1.67 | 0.0% / 0.0% | 40.0% / 40.0% | 4 of 4 |
| arrival | 5 | reports lost | 2.00 / 2.66 | 0.0% / 0.1% | 100.0% / 100.0% | 5 of 5 |
| arrival | 5 | lossy relay | 1.40 / 1.99 | 0.0% / 0.1% | 40.0% / 40.0% | 5 of 5 |
| arrival | 6 | reports lost | 2.00 / 2.65 | 0.0% / 0.1% | 100.0% / 100.0% | 6 of 6 |
| arrival | 6 | lossy relay | 1.40 / 2.02 | 0.0% / 0.2% | 39.9% / 39.9% | 6 of 6 |

The honest arm is 2.00 (2.03-2.06 for five and six senders under tick) with
tracking on and off, delivers everything, and raises no alarm. Tick timing with
four or five senders reads like three and six.

- **Under arrival timing the rule costs radio sends**: 9 to 33% more with
  reports lost and 13 to 44% with the lossy relay. It delivers no more, because
  there is no other way to D. Design 71 §4 measured 6 to 18% on this layout,
  but not like for like: its prototype (`shared.py`, on #621) ran under the
  default `tick` timing, on one `shared_lan` with free-space path loss rather
  than perfect wires. On these wires tick timing costs nothing (below), so
  that prototype's cost came from its channel, and the two figures are not
  comparable. Neither is the price on real radios.
- **A few packets loop**, with three to six senders: 0 to 36 a run, 0.30% at
  worst, more with more senders; none with tracking off or under tick timing.
  Counted from `Flow.hops`: with reports lost N carries everything, so a looped
  packet still arrives, and `Flow.fate` would call it delivered. Design 71 §4's
  "no packet looped" was counted that way (`wf-izh1`). Each loop goes round
  the senders for 30-40 ms as a new advert from D reaches them, then out
  through N. It is the case design 71 §5 leaves open: some senders keep a hop
  that is not failing on the older number while N brings the newest, and the
  ones that move off N close the circle through them (`wf-zs1n`, pinned in
  `sim/tests/test_shared_relay.py`).
- **Under tick timing the rule never moves a packet.** Every sender's record
  holds the others' offers (TQ 225 against N's 235, five senders, seed 1), but
  N's advert always comes first, so the bound of design 47 keeps each on N:
  design 71 §11's "the source does not pace its re-floods", seen from the
  honest side. Tick results on this layout say nothing about the rule.

Not measured: a shared radio channel, where frames collide and the extra sends
would cost most; lossy links between the senders; another OGM schedule
(`--mac-offset`).

Run: `uv run --group sim python sim/scenarios/shared_relay.py [--seeds N]
[--mac-offset N] [--jobs N] [--quick]`
"""

from __future__ import annotations

import dataclasses
import functools
import itertools
import statistics

from captured_device import MESH_ROOT_SEED, mesh
from wayfinder_sim import forge
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.insider import Insider
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import TIMINGS, Simulation
from wayfinder_sim.security import Credential
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.topology import complete_graph, pair

SENDERS = (3, 4, 5, 6)
RATE_HZ = 5.0
STREAM_START_S = 20.0
ONSET_S = 25.0
MEASURE_FROM_S = 30.0
MEASURE_TO_S = 425.0
ALARM_POLL_S = 1.0
LOSSY_DROP = 0.6
SEEDS = 6
RELAY, DEST = "N", "D"

ARMS: dict[str, Insider | None] = {
    "honest": None,
    "reports lost": Insider(frozenset({forge.PACKET_DELIVERY_REPORT})),
    "lossy relay": Insider.grayhole(LOSSY_DROP),
}
"""What `N` does from `ONSET_S` in each arm, `None` for nothing."""


@dataclasses.dataclass(frozen=True)
class Run:
    """One seed of one cell."""

    senders: int
    arm: str
    tracked: bool
    timing: str
    seed: int
    delivered: float
    sends_per_packet: float
    looped: float
    alarmed: int
    """How many senders' routers raised `data_not_delivered` against `N`."""


def run_one(
    senders: int,
    arm: str,
    tracked: bool,
    timing: str,
    seed: int,
    *,
    mac_offset: int = 0,
    to_s: float = MEASURE_TO_S,
) -> Run:
    """Run one seed of one cell and measure the packets sent from
    `MEASURE_FROM_S` to `to_s`."""
    names = [f"S{i}" for i in range(senders)]
    nodes = [
        Node(n, credential=Credential(), track_data=tracked)
        for n in [*names, RELAY, DEST]
    ]
    wire = PerfectWire()
    links = [
        *complete_graph([*names, RELAY], wire),
        pair(RELAY, DEST, wire),
    ]
    mac_seed = seed + mac_offset
    sim = Simulation(
        nodes,
        links,
        seed=seed,
        mesh=mesh(MESH_ROOT_SEED, mac_seed),
        timing=timing,
        mac_seed=mac_seed,
    )
    flows = [
        sim.stream(
            n,
            DEST,
            rate_hz=RATE_HZ,
            start_s=STREAM_START_S,
            duration_s=to_s - STREAM_START_S,
        )
        for n in names
    ]
    insider = ARMS[arm]
    if insider is not None:
        sim.misbehave(RELAY, insider, at_s=ONSET_S)

    relay_mac = str(sim.mac(RELAY))
    alarmed: set[str] = set()
    end_s = to_s + 1.0
    while sim.env.now / 1000.0 < end_s:
        sim.run(until_s=min(sim.env.now / 1000.0 + ALARM_POLL_S, end_s))
        for n in names:
            if ("data_not_delivered", relay_mac) in sim.driver(n).alarms():
                alarmed.add(n)

    packets = [
        (flow, seq)
        for flow in flows
        for seq, t in flow.sent
        if MEASURE_FROM_S <= t <= to_s
    ]
    return Run(
        senders=senders,
        arm=arm,
        tracked=tracked,
        timing=timing,
        seed=seed,
        delivered=sum(seq in f.received for f, seq in packets) / len(packets),
        sends_per_packet=sum(len(f.hops(seq)) for f, seq in packets) / len(packets),
        looped=sum(_revisits(f.hops(seq)) for f, seq in packets) / len(packets),
        alarmed=len(alarmed),
    )


def _revisits(hops: list) -> bool:
    """Some radio sent the packet twice. Not `Flow.fate`, which says
    `"delivered"` first and so hides every loop that then reached `D`."""
    senders = [h.sender for h in hops]
    return len(set(senders)) < len(senders)


def _cell(key: tuple[int, str, bool, str, int], **kw) -> list[Run]:
    return [run_one(*key, **kw)]


def table(runs: list[Run]) -> str:
    """Means over seeds, one row per cell, tracking off beside on."""

    def mean(rs: list[Run], field: str) -> float:
        return statistics.fmean(getattr(r, field) for r in rs)

    by: dict[tuple[str, int, str, bool], list[Run]] = {}
    for r in runs:
        by.setdefault((r.timing, r.senders, r.arm, r.tracked), []).append(r)
    rows = [
        (
            "| timing | senders | arm | sends per packet, off / on | looped, off / on "
            "| delivered, off / on | senders alarmed on N |"
        ),
        "|---|---|---|---|---|---|---|",
    ]
    for timing, senders, arm in itertools.product(TIMINGS, SENDERS, ARMS):
        off, on = (
            by.get((timing, senders, arm, False)),
            by.get((timing, senders, arm, True)),
        )
        if not off or not on:
            continue
        lo, hi = min(r.alarmed for r in on), max(r.alarmed for r in on)
        alarm = f"{lo}" if lo == hi else f"{lo}-{hi}"
        rows.append(
            f"| {timing} | {senders} | {arm} "
            f"| {mean(off, 'sends_per_packet'):.2f} / {mean(on, 'sends_per_packet'):.2f} "
            f"| {mean(off, 'looped'):.1%} / {mean(on, 'looped'):.1%} "
            f"| {mean(off, 'delivered'):.1%} / {mean(on, 'delivered'):.1%} "
            f"| {alarm} of {senders} |"
        )
    return "\n".join(rows)


def main() -> None:
    parser = arguments(__doc__, seeds=SEEDS, export=False)
    parser.add_argument(
        "--quick", action="store_true", help="three and five senders, to 120 s"
    )
    args = parser.parse_args()
    senders = (3, 5) if args.quick else SENDERS
    to_s = 120.0 if args.quick else MEASURE_TO_S
    keys = list(
        itertools.product(senders, ARMS, (False, True), TIMINGS, range(args.seeds))
    )
    runs, _ = run_over(
        functools.partial(_cell, mac_offset=args.mac_offset, to_s=to_s),
        keys,
        jobs=args.jobs,
    )
    print(table(runs))


if __name__ == "__main__":
    main()
