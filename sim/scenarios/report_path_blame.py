"""Report-path blame: a captured radio on the way the delivery reports come back,
and not on the way the data goes, drops the reports. How often does the source
then blame its honest first hop, on links that lose frames?

Design 46 §7.4 asks for this false-alarm rate. The red-team battery has the
layout on perfect wires (`_report_path_run` in `red_team.py`), where the
honest hop is blamed every time, and the random fields of
`delivery_rank_shadow.py` give the share of packets a rule would move, not how
often the alarm is false. This sweep adds loss and a control.

**Setup.** `red_team.py`'s four radios: `field` streams to `hq` at `RATE_HZ`;
`good` and `relay` each join the two. Every link reads a little worse in one
direction, so the data goes through `good` and `hq`'s reports come back
through `relay`, and every link loses `loss` of its frames at random, in both
directions. The mesh is signed and the radios track their data, so the router
acts on its reports. From `ONSET_S`, `relay` does what its arm says:

- `honest`: nothing. An alarm against `good` here is what loss alone raises.
- `drops reports`: `ReportDropper`, which drops a flow's reports unless it
  carries that flow, and carries everything else.

A run counts only if, just before `ONSET_S`, the data goes through `good` and
the reports through `relay` (`asymmetric`); on lossy links the two ends
sometimes pick the same way, and then the layout is not the one asked about.

**What is measured**, from `ONSET_S` to `END_S`: whether `field`'s router
raised `data_not_delivered` against `good` and how long after the onset
(`driver.alarms()`, read every `ALARM_POLL_S`), whether the data still goes
through `good` at the end, and the share of the data sent after the onset that
arrived.

**What it finds.** Seeds 0-19 on ffb87d09, `--mac-offset` 0 and 1000 (two
draws of the OGM schedule), about 30 s each on two cores. Both draws summed, so
each cell is out of 40 runs; "two ways" is how many were asymmetric, and the
next three columns count only those:

| timing | loss | arm | two ways | `good` blamed | median s to blame | data still via `good` | delivered |
|---|---|---|---|---|---|---|---|
| tick | 0% | honest | 40 | 0 | - | 40 | 1.000 |
| tick | 0% | drops reports | 40 | 40 | 7.2 | 40 | 1.000 |
| tick | 5% | honest | 39 | 0 | - | 39 | 0.904 |
| tick | 5% | drops reports | 39 | 39 | 6.6, 7.2 | 36 | 0.903 |
| tick | 10% | honest | 40 | 9 | 23.2, 24.0 | 40 | 0.812 |
| tick | 10% | drops reports | 40 | 40 | 6.5 | 34 | 0.810 |
| tick | 20% | honest | 37 | 37 | -0.2, 8.6 | 33 | 0.629 |
| tick | 20% | drops reports | 37 | 37 | -0.2, 6.1 | 29 | 0.628 |
| arrival | 0% | honest | 40 | 0 | - | 40 | 1.000 |
| arrival | 0% | drops reports | 40 | 40 | 7.2 | 40 | 1.000 |
| arrival | 5% | honest | 40 | 2 | 21.8 | 40 | 0.905 |
| arrival | 5% | drops reports | 40 | 40 | 6.9, 7.0 | 36 | 0.904 |
| arrival | 10% | honest | 39 | 6 | 20.8, 32.1 | 39 | 0.812 |
| arrival | 10% | drops reports | 39 | 39 | 6.5, 6.8 | 36 | 0.815 |
| arrival | 20% | honest | 35 | 35 | 1.4, 7.8 | 30 | 0.627 |
| arrival | 20% | drops reports | 35 | 35 | 2.5, 4.8 | 27 | 0.635 |

Medians are per draw, one figure where the two agree; a negative one means the
alarm was already up at the onset.

- **Loss does not hide the dropper.** It has `good` blamed in every asymmetric
  run at every loss, 6.5 to 7.2 s after the onset up to 10% loss, as on the
  perfect wires of the red-team case.
- **Loss alone blames `good` too, later and less often**: 17 of 158 honest runs
  at 5-10% loss, 21 to 32 s after the onset, and every run at 20%, where two
  hops deliver 64% and the alarm is right. So the dropper's false alarm is its
  own only up to about 10% loss per link; at 20% the loss already raises it.
- **The false alarm moves the data onto the dropper.** The router acts on it
  (design 71), and in 16 of 158 dropper runs at 5-10% loss the data ends on
  `field`-`relay`-`hq`; in none of the 158 honest runs does it. Every moved
  run in the sweep went onto `relay`. Once it carries the flow, `relay` passes
  its reports, so it looks honest and keeps it. The data still arrives, because
  this `relay` carries data; one that then dropped it would have drawn the flow
  to itself first. On perfect wires it never moves, so the red-team case, which
  judges BY DESIGN while nothing moves, does not see this.
- Delivery after the onset is what the links give (0.9² and 0.8²) in both
  arms, within 0.01.

**What it cannot say.** Four radios and one flow: on a larger field the way
back and the data's way may share hops, and other flows may cross `relay`.
"""

from __future__ import annotations

import dataclasses
import functools
import itertools
import random
import statistics

import wayfinder_py as wf
from captured_device import MESH_ROOT_SEED, mesh
from wayfinder_sim.channel import ChannelSample
from wayfinder_sim.insider import Insider, ReportDropper
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import TIMINGS, Simulation
from wayfinder_sim.security import Credential
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.topology import path as topology_path

LOSSES = (0.0, 0.05, 0.1, 0.2)
RATE_HZ = 10.0
STREAM_START_S = 20.0
ONSET_S = 40.0
END_S = 100.0
ALARM_POLL_S = 0.25
SEEDS = 20

ARMS: dict[str, Insider | None] = {
    "honest": None,
    "drops reports": ReportDropper(),
}
"""What `relay` does from `ONSET_S` in each arm, `None` for nothing."""


@dataclasses.dataclass(frozen=True)
class LossyOneWay:
    """`red_team.PoorerOneWay`, losing `loss` of the frames it carries."""

    poorer_east: bool
    loss: float

    def evaluate(
        self, tx: Vec3, rx: Vec3, t_s: float, rng: random.Random
    ) -> ChannelSample:
        poorer = (rx.x > tx.x) == self.poorer_east
        return ChannelSample(
            metrics=wf.PyLinkMetrics(quality=200 if poorer else 255),
            delivery_probability=1.0 - self.loss,
        )


@dataclasses.dataclass(frozen=True)
class Run:
    """One seed of one cell."""

    arm: str
    loss: float
    timing: str
    seed: int
    asymmetric: bool
    """Data through `good` and reports through `relay` just before the onset."""
    blamed_after_s: float | None
    """Seconds from the onset to when `field`'s alarm against `good` was first
    seen, negative if it was already up, or `None` if it never was."""
    path: tuple[str, ...] | None
    """The data's path at the end."""
    after: float
    """Share of the data sent from the onset on that arrived."""


def run_one(
    arm: str, loss: float, timing: str, seed: int, *, mac_offset: int = 0
) -> Run:
    """Run one seed of one cell."""
    east = {"field": 0.0, "good": 1.0, "relay": 1.0, "hq": 2.0}
    mac_seed = seed + mac_offset
    sim = Simulation(
        [
            Node(
                name,
                credential=Credential(),
                track_data=True,
                mobility=Static(Vec3(x, 0.0, 0.0)),
            )
            for name, x in east.items()
        ],
        [
            # An advert travels against the data it draws.
            *topology_path(["field", "good", "hq"], LossyOneWay(True, loss)),
            *topology_path(["field", "relay", "hq"], LossyOneWay(False, loss)),
        ],
        seed=seed,
        mesh=mesh(MESH_ROOT_SEED, mac_seed),
        timing=timing,
        mac_seed=mac_seed,
    )
    flow = sim.stream(
        "field", "hq", rate_hz=RATE_HZ, start_s=STREAM_START_S, duration_s=END_S - 21.0
    )
    insider = ARMS[arm]
    if insider is not None:
        sim.misbehave("relay", insider, at_s=ONSET_S)
    sim.run(until_s=ONSET_S - 0.5)
    asymmetric = (sim.route_path("field", "hq"), sim.route_path("hq", "field")) == (
        ("field", "good", "hq"),
        ("hq", "relay", "field"),
    )
    good = str(sim.mac("good"))
    blamed_after_s = None
    while sim.env.now / 1000.0 < END_S:
        sim.run(until_s=min(sim.env.now / 1000.0 + ALARM_POLL_S, END_S))
        if (
            blamed_after_s is None
            and ("data_not_delivered", good) in sim.driver("field").alarms()
        ):
            blamed_after_s = sim.env.now / 1000.0 - ONSET_S
    return Run(
        arm=arm,
        loss=loss,
        timing=timing,
        seed=seed,
        asymmetric=asymmetric,
        blamed_after_s=blamed_after_s,
        path=sim.route_path("field", "hq"),
        after=flow.delivery_ratio(ONSET_S, END_S - 1.0) or 0.0,
    )


def _cell(key: tuple[str, float, str, int], **kw) -> list[Run]:
    return [run_one(*key, **kw)]


def table(runs: list[Run]) -> str:
    """One row per cell. The last four columns count only asymmetric runs."""
    by: dict[tuple[str, float, str], list[Run]] = {}
    for r in runs:
        by.setdefault((r.timing, r.loss, r.arm), []).append(r)
    rows = [
        (
            "| timing | loss | arm | went two ways | good blamed | median s to blame "
            "| data still via good | delivered after onset |"
        ),
        "|---|---|---|---|---|---|---|---|",
    ]
    for timing, loss, arm in itertools.product(TIMINGS, LOSSES, ARMS):
        cell = by.get((timing, loss, arm))
        if not cell:
            continue
        two = [r for r in cell if r.asymmetric]
        times = [r.blamed_after_s for r in two if r.blamed_after_s is not None]
        median = f"{statistics.median(times):.1f}" if times else "-"
        delivered = f"{statistics.fmean(r.after for r in two):.3f}" if two else "-"
        rows.append(
            f"| {timing} | {loss:.0%} | {arm} | {len(two)} of {len(cell)} "
            f"| {len(times)} of {len(two)} | {median} "
            f"| {sum(r.path == ('field', 'good', 'hq') for r in two)} of {len(two)} | {delivered} |"
        )
    return "\n".join(rows)


def main() -> None:
    args = arguments(__doc__, seeds=SEEDS, export=False).parse_args()
    keys = list(itertools.product(ARMS, LOSSES, TIMINGS, range(args.seeds)))
    runs, _ = run_over(
        functools.partial(_cell, mac_offset=args.mac_offset), keys, jobs=args.jobs
    )
    print(table(runs))


if __name__ == "__main__":
    main()
