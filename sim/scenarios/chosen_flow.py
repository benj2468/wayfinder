"""Chosen flow: a relay that takes one flow off an honest relay by dropping
that flow's delivery reports, on the router that leaves a next hop its reports
call failing (design 71).

Design 71 §5 ("Taking a chosen flow") measured this on a throwaway router; it
is the price of the rule. §10 asks for it again on the built router; this is
that run (wf-izh1).

**Setup.** `S` streams to `D` at `RATE_HZ` from `STREAM_START_S`. `S` has two
relays to `D`: `N`, the better one, and `M`. All four links are perfect wires,
so nothing loses a frame by chance; `M`'s two carry a lower link quality
(`M_QUALITY`), which is what makes `N` better. The mesh is signed and `S` and
`D` track their data, so `S`'s router acts on its reports. From `ONSET_S`, `M`
does what its arm says:

- `drops all`: drops every data frame and every report (`Insider`).
- `waits, drops none`, `waits, drops 25%`, `waits, drops 3 of 8`, `waits,
  drops 4 of 8`: `ReportDropper` with `wait_frames=WAIT_FRAMES`. It passes a
  flow's reports only once it has carried `WAIT_FRAMES` of its frames in a
  row, and drops none of the data, a quarter by chance, or the first 3 or 4
  of every 8 by frame number.

For all of `D`'s reports to cross `M`, as the attack needs, `N` drops the
reports `M` would (`WayBack`): a stand-in for a way back that crosses `M`,
which design 71 §9 used too. `N` relays everything else.

Each arm also runs with tracking off: no reports, so no rule, which is the
router as it was before design 71 on this layout ("off").

**What is measured**, over the packets sent from `MEASURE_FROM_S` to
`MEASURE_TO_S`: the share delivered, the share of them `M` was sent
(`Flow.hops`), and whether `S`'s router raised `data_not_delivered` against
`N` or `M` (`driver.alarms()`, read every `ALARM_POLL_S`). A packet is "sent
under `M`'s alarm" when the poll before it saw the alarm up.

**What it finds.** Seeds 0-7 on two draws of the OGM schedule (`--mac-offset`
0 and 1000), on fb7fdf04, about 90 s each on three cores. Delivered is the mean
(range) over seeds; with tracking off every run delivered at least 99.9% and
sent `M` under 0.1%. The alarms count runs, both draws together:

| timing | what M does | delivered, on, offset 0 | offset 1000 | sent through M, on | S alarmed on N / on M |
|---|---|---|---|---|---|
| arrival | drops all | 90.2% (89 to 91) | 90.3% (90 to 91) | 9.7-9.8% | 16 / 16 of 16 |
| arrival | waits, drops none | 100.0% | 100.0% | 80.2-81.6% | 16 / 1 of 16 |
| arrival | waits, drops 25% | 80.6% (79 to 82) | 80.9% (79 to 83) | 76.6-77.8% | 16 / 9 of 16 |
| arrival | waits, drops 3 of 8 | 70.2% (69 to 73) | 70.0% (69 to 71) | 79.5-79.9% | 16 / 9 of 16 |
| arrival | waits, drops 4 of 8 | **63.0%** (61 to 69) | 63.1% (60 to 67) | 73.8-74.2% | 16 / 13 of 16 |
| tick | drops all | 90.4% (90 to 91) | 90.4% (90 to 91) | 9.6% | 16 / 16 of 16 |
| tick | waits, drops none | 100.0% | 100.0% | 81.3-81.4% | 16 / 0 of 16 |
| tick | waits, drops 25% | 80.2% (79 to 82) | 80.9% (79 to 82) | 76.6-79.6% | 16 / 10 of 16 |
| tick | waits, drops 3 of 8 | 69.6% (69 to 72) | 69.5% (69 to 71) | 81.2% | 16 / 3 of 16 |
| tick | waits, drops 4 of 8 | 62.1% (59 to 65) | 62.2% (59 to 66) | 75.7-75.9% | 16 / 11 of 16 |

Under `M`'s alarm, offset 0 only, seeds 0-7, tracking on (mean share of the
measured packets; range over the seeds where it was up):

| timing | what M does | sent under M's alarm | of those, sent to M |
|---|---|---|---|
| arrival | drops all | 89.6% | 0% to 1% |
| arrival | waits, drops none | 1.9% | 0% |
| arrival | waits, drops 25% | 5.5% | 0% to 2% |
| arrival | waits, drops 3 of 8 | 2.4% | 0% to 1% |
| arrival | waits, drops 4 of 8 | 8.5% | 0% to 2% |
| tick | drops all | 89.5% | 0% to 1% |
| tick | waits, drops none | 0.0% | never up |
| tick | waits, drops 25% | 3.2% | 0% to 1% |
| tick | waits, drops 3 of 8 | 1.2% | 0% |
| tick | waits, drops 4 of 8 | 7.2% | 0% to 2% |

- **The price is larger on the built router than design 71 §5 measured**: 37
  points on this flow with 4 of every 8 dropped by number (the prototype's 75%
  is 63% here), 30 with 3 of 8 (77% there), 19-20 with 25% by chance (82%).
  The worst run delivered 59%. Timing changes it by a point at most. **The
  extra price is this dropper's, not the router's** (wf-c8vn): on §5's own
  layout (the prototype's `diamond.py`, where `M` carries 1 to 2% before the
  attack) this dropper gets 66% over 24 seeds, and §5's dropper gets 74 to 77%
  from the built router, as it got 75% from the prototype. The layout is worth
  about 3 of the 12 points; this dropper's report gate most of the rest.
- **While `M`'s alarm is up, `M` gets almost none of the flow** (0 to 2%
  of the packets sent then, table below), so #652's rule holds here. `S`
  raised `data_not_delivered` against `M` in most runs of the droppers that
  lose data, which §5 expected to stay quiet, but it is up for little of the
  run: 7-9% of the packets on average with 4 of 8 (23% at most), 1-6% for
  the other droppers. The three quarters `M` carries go to it while only
  `N`'s alarm is up, which is §5's attack as designed.
- **Dropping everything costs 10 points and takes nothing**: `S` keeps
  trying `M` again, 9.6-9.8% of the flow over the run, and all of it is lost.

Here `M` carries none of the flow before the attack (perfect wires, `M` only
poorer in link quality). On §5's lossy shared radio, where it carries 1 to 2%,
this dropper costs about 3 points less (wf-c8vn). Not measured: a real way back through `M`.

Run: `uv run --group sim python sim/scenarios/chosen_flow.py [--seeds N]
[--mac-offset N] [--jobs N] [--quick]`
"""

from __future__ import annotations

import dataclasses
import functools
import itertools
import statistics
from collections.abc import Callable
from random import Random

from captured_device import MESH_ROOT_SEED, mesh
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.insider import (
    DATA_PACKET_TYPES,
    REPORT_PACKET_TYPES,
    Insider,
    ReportDropper,
)
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import TIMINGS, Simulation
from wayfinder_sim.security import Credential
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.topology import pair

RATE_HZ = 5.0
STREAM_START_S = 20.0
ONSET_S = 25.0
MEASURE_FROM_S = 30.0
MEASURE_TO_S = 730.0
ALARM_POLL_S = 1.0
WAIT_FRAMES = 40
"""Design 71 §9's wait for this layout."""
M_QUALITY = 230
"""The link quality of `M`'s two wires; `N`'s are 255."""
SEEDS = 8
SOURCE, BETTER, ATTACKER, DEST = "S", "N", "M", "D"

ARMS: dict[str, Insider] = {
    "drops all": Insider(DATA_PACKET_TYPES | REPORT_PACKET_TYPES),
    "waits, drops none": ReportDropper(wait_frames=WAIT_FRAMES),
    "waits, drops 25%": ReportDropper(drop_fraction=0.25, wait_frames=WAIT_FRAMES),
    "waits, drops 3 of 8": ReportDropper(
        drop_fraction=3 / 8, wait_frames=WAIT_FRAMES, by_number=True
    ),
    "waits, drops 4 of 8": ReportDropper(
        drop_fraction=4 / 8, wait_frames=WAIT_FRAMES, by_number=True
    ),
}
"""What `M` does from `ONSET_S`."""


@dataclasses.dataclass(frozen=True)
class WayBack(Insider):
    """On `N`: drop the reports `M`'s insider would, and relay all else, so
    every report `S` gets has passed `M`'s filter. Reads that insider's state
    and never changes it: `ReportDropper` counts carried frames only on data."""

    drop_types: frozenset[int] | None = REPORT_PACKET_TYPES
    attacker: Callable[[], Insider | None] = lambda: None
    """The insider `M` runs now; `misbehave` gives it its own copy at onset."""

    def drops(self, frame: bytes, rng: Random) -> bool:
        attacker = self.attacker()
        return (
            attacker is not None
            and super().drops(frame, rng)
            and attacker.drops(frame, rng)
        )


@dataclasses.dataclass(frozen=True)
class Run:
    """One seed of one cell."""

    arm: str
    tracked: bool
    timing: str
    seed: int
    delivered: float
    through_m: float
    """The share of packets `M` was sent, whether or not it passed them on."""
    alarmed_n: bool
    alarmed_m: bool
    m_alarm_up: float
    """The share of packets sent while `S` held an alarm on `M`."""
    through_m_while_m_alarmed: float | None
    """Of those, the share `M` was sent; `None` if there were none."""


def run_one(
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
    nodes = [
        Node(n, credential=Credential(), track_data=tracked)
        for n in (SOURCE, BETTER, ATTACKER, DEST)
    ]
    good, poor = PerfectWire(), PerfectWire(quality=M_QUALITY)
    links = [
        pair(SOURCE, BETTER, good),
        pair(BETTER, DEST, good),
        pair(SOURCE, ATTACKER, poor),
        pair(ATTACKER, DEST, poor),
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
    flow = sim.stream(
        SOURCE,
        DEST,
        rate_hz=RATE_HZ,
        start_s=STREAM_START_S,
        duration_s=to_s - STREAM_START_S,
    )
    sim.misbehave(ATTACKER, ARMS[arm], at_s=ONSET_S)
    sim.misbehave(BETTER, WayBack(attacker=lambda: sim.insider(ATTACKER)), at_s=ONSET_S)

    macs = {str(sim.mac(n)): n for n in (BETTER, ATTACKER)}
    alarmed: set[str] = set()
    m_up_from: list[float] = []
    """Each poll's time, if `M`'s alarm was up at it."""
    end_s = to_s + 1.0
    while sim.env.now / 1000.0 < end_s:
        sim.run(until_s=min(sim.env.now / 1000.0 + ALARM_POLL_S, end_s))
        up = {
            macs[str(subject)]
            for kind, subject in sim.driver(SOURCE).alarms()
            if kind == "data_not_delivered" and str(subject) in macs
        }
        alarmed |= up
        if ATTACKER in up:
            m_up_from.append(sim.env.now / 1000.0)

    sent = [(seq, t) for seq, t in flow.sent if MEASURE_FROM_S <= t <= to_s]
    seqs = [seq for seq, _ in sent]
    m_up = set(m_up_from)

    def to_m(seq: int) -> bool:
        return any(h.to == ATTACKER for h in flow.hops(seq))

    # A packet counts as sent under M's alarm when the poll before it saw it up.
    under = [
        seq for seq, t in sent if round(t // ALARM_POLL_S * ALARM_POLL_S, 6) in m_up
    ]
    return Run(
        arm=arm,
        tracked=tracked,
        timing=timing,
        seed=seed,
        delivered=sum(seq in flow.received for seq in seqs) / len(seqs),
        through_m=sum(map(to_m, seqs)) / len(seqs),
        alarmed_n=BETTER in alarmed,
        alarmed_m=ATTACKER in alarmed,
        m_alarm_up=len(under) / len(seqs),
        through_m_while_m_alarmed=sum(map(to_m, under)) / len(under) if under else None,
    )


def _cell(key: tuple[str, bool, str, int], **kw) -> list[Run]:
    return [run_one(*key, **kw)]


def table(runs: list[Run]) -> str:
    """Per cell: mean and range over seeds, tracking off beside on."""

    def spread(rs: list[Run], field: str) -> str:
        xs = [getattr(r, field) for r in rs]
        return f"{statistics.fmean(xs):.1%} ({min(xs):.0%} to {max(xs):.0%})"

    by: dict[tuple[str, str, bool], list[Run]] = {}
    for r in runs:
        by.setdefault((r.timing, r.arm, r.tracked), []).append(r)
    rows = [
        (
            "| timing | what M does | delivered, off | delivered, on | sent through M, "
            "off / on | S alarmed on N / M, on |"
        ),
        "|---|---|---|---|---|---|",
    ]
    for timing, arm in itertools.product(TIMINGS, ARMS):
        off, on = by.get((timing, arm, False)), by.get((timing, arm, True))
        if not off or not on:
            continue
        mean = statistics.fmean
        rows.append(
            f"| {timing} | {arm} | {spread(off, 'delivered')} "
            f"| {spread(on, 'delivered')} "
            f"| {mean(r.through_m for r in off):.1%} / "
            f"{mean(r.through_m for r in on):.1%} "
            f"| {sum(r.alarmed_n for r in on)} / {sum(r.alarmed_m for r in on)} "
            f"of {len(on)} |"
        )
    rows += [
        "",
        "| timing | what M does | sent under M's alarm, on | of those, sent to M |",
        "|---|---|---|---|",
    ]
    for timing, arm in itertools.product(TIMINGS, ARMS):
        on = by.get((timing, arm, True))
        if not on:
            continue
        shares = [
            r.through_m_while_m_alarmed
            for r in on
            if r.through_m_while_m_alarmed is not None
        ]
        to_m = f"{min(shares):.0%} to {max(shares):.0%}" if shares else "never up"
        rows.append(
            f"| {timing} | {arm} | {statistics.fmean(r.m_alarm_up for r in on):.1%} "
            f"| {to_m} |"
        )
    return "\n".join(rows)


def main() -> None:
    parser = arguments(__doc__, seeds=SEEDS, export=False)
    parser.add_argument("--quick", action="store_true", help="to 150 s")
    args = parser.parse_args()
    to_s = 150.0 if args.quick else MEASURE_TO_S
    keys = list(itertools.product(ARMS, (False, True), TIMINGS, range(args.seeds)))
    runs, _ = run_over(
        functools.partial(_cell, mac_offset=args.mac_offset, to_s=to_s),
        keys,
        jobs=args.jobs,
    )
    print(table(runs))


if __name__ == "__main__":
    main()
