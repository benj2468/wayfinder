"""What a data-only insider shows the routers, measured over seeds.

`insider_twin` compares an attacked field with its honest twin exactly, and
on traffic-free fields a selective forwarder or grayhole leaves the routers'
state bit for bit the same. Once the field carries data across the insider
(`randomise.TrafficRanges`, wf-ef7w) that exact comparison says nothing: the
twins differ at almost every instant, partly through the attack and partly
because an insider keeping frames off the air shifts every later draw of the
shared channel noise. So this compares them over seeds instead.

Each episode is run three times, from the same `FieldDraw`:

- **attacked**: the field as drawn;
- **twin**: `insider_twin.honest_twin`, the same field with no insider;
- **placebo**: the twin again on other channel dice
  (`FieldDraw.build_simulation(delivery_seed=...)`). It differs from the twin
  by noise alone, so it shows how far two runs drift on noise.

In each run, from onset to the end, every honest router's view of the
insider is pooled (`insider_view`): the mean of each candidate feature over
the slots whose next hop is an insider, the share of rows that hold such a
slot (`offered`), and of those, the share whose router selects it
(`selected`). Rows at the insider and rows towards it are left out. The
episode's **attack shift** is attacked minus twin and its **placebo shift**
placebo minus twin. Over episodes, a mean attack shift well outside the
placebo's spread (`shift`'s t) is something the insider shows the routers;
one no larger than the placebo is noise.

    uv run python -m wayfinder_ml.insider_signal --seeds 120 --first-seed 100

`--dropped-only` keeps the episodes whose insider withheld data: where the
run's routes went around it, the attacked run *is* its twin, which dilutes
the shift without telling anything about what withholding shows.

Needs the simulator, not torch.
"""

from __future__ import annotations

import argparse
import dataclasses
import math
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

import numpy as np

from .features import RouterSnapshot, _candidate_row
from .generate import _advance, router_snapshot
from .insider_twin import ONSET_S, honest_twin
from .schema import CANDIDATE_FEATURES

STATS: tuple[str, ...] = (*CANDIDATE_FEATURES, "offered", "selected")
"""What `InsiderView.means` reports, in order: each candidate feature's mean
over the slots through an insider, then the share of rows offering such a
slot and the share of those selecting it."""

PLACEBO_DICE = "{seed}/placebo"
"""The placebo run's `delivery_seed`, formatted with the field's seed."""


@dataclasses.dataclass(frozen=True)
class InsiderView:
    """Honest routers' view of the insiders, summed over snapshots."""

    rows: int
    """Rows considered: an honest router's destination other than an
    insider, with at least one candidate."""
    offering: int
    """Of `rows`, those holding a candidate whose next hop is an insider."""
    selecting: int
    """Of `offering`, those whose router selects an insider."""
    slots: int
    """Candidate slots whose next hop is an insider."""
    sums: np.ndarray
    """`(len(CANDIDATE_FEATURES),)` the features summed over `slots`."""

    def __add__(self, other: InsiderView) -> InsiderView:
        return InsiderView(
            rows=self.rows + other.rows,
            offering=self.offering + other.offering,
            selecting=self.selecting + other.selecting,
            slots=self.slots + other.slots,
            sums=self.sums + other.sums,
        )

    def means(self) -> np.ndarray:
        """`(len(STATS),)`, in `STATS` order; NaN where there is nothing to
        average (no slot through an insider, or no row)."""
        features = (
            self.sums / self.slots if self.slots else np.full_like(self.sums, np.nan)
        )
        offered = self.offering / self.rows if self.rows else math.nan
        selected = self.selecting / self.offering if self.offering else math.nan
        return np.array([*features, offered, selected], float)


def _empty() -> InsiderView:
    return InsiderView(0, 0, 0, 0, np.zeros(len(CANDIDATE_FEATURES)))


def insider_view(
    snapshots: Iterable[RouterSnapshot], insiders: frozenset[str]
) -> InsiderView:
    """Pool what the routers in `snapshots` hold of paths through `insiders`.

    Features are `features._candidate_row`'s, the ones a model is trained on.
    An insider's own table is not an honest router's view, and a route to
    an insider ends there whatever it withholds, so both are left out."""
    rows = offering = selecting = slots = 0
    sums = np.zeros(len(CANDIDATE_FEATURES))
    for snapshot in snapshots:
        if snapshot.node in insiders:
            continue
        links = {link.neighbor: link for link in snapshot.links}
        for originator in snapshot.originators:
            if originator.originator in insiders or not originator.paths:
                continue
            rows += 1
            via = [p for p in originator.paths if p.neighbor in insiders]
            if not via:
                continue
            offering += 1
            selecting += originator.best_next_hop in insiders
            for path in via:
                slots += 1
                sums += _candidate_row(
                    path, originator, links.get(path.neighbor), snapshot.now_ms
                )
    return InsiderView(rows, offering, selecting, slots, sums)


@dataclasses.dataclass(frozen=True)
class SignalEpisode:
    """One field's three runs, each reduced to `InsiderView.means`."""

    seed: int
    behaviour: str
    """The insiders' behaviours, sorted and comma-joined."""
    attacked: np.ndarray
    twin: np.ndarray
    placebo: np.ndarray
    insider_drops: int
    """Frames the insiders withheld in the attacked run: zero when the run's
    routes went around them, or the behaviour only delays."""

    @property
    def attack_shift(self) -> np.ndarray:
        """Attacked minus twin, per `STATS`."""
        return self.attacked - self.twin

    @property
    def placebo_shift(self) -> np.ndarray:
        """Placebo minus twin, per `STATS`: the drift noise alone gives."""
        return self.placebo - self.twin


def run_episode(field: Any, *, end_s: float, interval_s: float) -> SignalEpisode:
    """Run `field`, its honest twin and the placebo twin to `end_s`, pooling
    each one's `insider_view` every `interval_s` from the first onset on."""
    if not field.insiders:
        raise ValueError(f"seed {field.seed} has no insider to compare against")
    insiders = frozenset(i.node for i in field.insiders)
    onset_s = min(i.at_s for i in field.insiders)
    twin = honest_twin(field)
    sims = (
        field.build_simulation(),
        twin.build_simulation(),
        twin.build_simulation(delivery_seed=PLACEBO_DICE.format(seed=field.seed)),
    )
    views = [_empty() for _ in sims]
    instants = np.arange(onset_s, end_s + 1e-9, interval_s)
    for t_s in instants:
        for k, sim in enumerate(sims):
            _advance(sim, float(t_s))
            views[k] = views[k] + insider_view(
                (router_snapshot(sim, n) for n in sim.node_names), insiders
            )
    return SignalEpisode(
        seed=field.seed,
        behaviour=",".join(sorted({i.behaviour for i in field.insiders})),
        attacked=views[0].means(),
        twin=views[1].means(),
        placebo=views[2].means(),
        insider_drops=sum(sims[0].insider_drops(n) for n in insiders),
    )


@dataclasses.dataclass(frozen=True)
class Shift:
    """One statistic's shift over episodes."""

    n: int
    """Episodes where it is defined in both runs."""
    mean: float
    sd: float
    """Sample standard deviation over those episodes."""
    t: float
    """`mean / (sd / sqrt(n))`: NaN with fewer than two episodes or no
    spread. Past about ±2 the mean is unlikely to be zero."""


def shift(values: np.ndarray) -> Shift:
    """Summarise one statistic's per-episode shifts, skipping NaN."""
    v = values[~np.isnan(values)]
    n = int(v.size)
    mean = float(v.mean()) if n else math.nan
    sd = float(v.std(ddof=1)) if n > 1 else math.nan
    t = mean / (sd / math.sqrt(n)) if n > 1 and sd > 0 else math.nan
    return Shift(n=n, mean=mean, sd=sd, t=t)


def report(episodes: list[SignalEpisode]) -> list[dict[str, Any]]:
    """One line per behaviour and statistic, and one per statistic for all
    behaviours: the attack shift beside the placebo shift."""
    by_behaviour: dict[str, list[SignalEpisode]] = defaultdict(list)
    for e in episodes:
        by_behaviour[e.behaviour].append(e)
    lines = []
    for behaviour, group in sorted(by_behaviour.items()) + [("all", episodes)]:
        attack = np.stack([e.attack_shift for e in group])
        placebo = np.stack([e.placebo_shift for e in group])
        for k, stat in enumerate(STATS):
            lines.append(
                {
                    "behaviour": behaviour,
                    "stat": stat,
                    "episodes": len(group),
                    "attack": shift(attack[:, k]),
                    "placebo": shift(placebo[:, k]),
                }
            )
    return lines


def _fmt(s: Shift) -> str:
    if s.n == 0:
        return "–"
    t = "–" if math.isnan(s.t) else f"{s.t:+.1f}"
    return f"{s.mean:+.3f} ± {s.sd:.3f} (t {t}, n {s.n})"


def _print(lines: list[dict[str, Any]], episodes: list[SignalEpisode]) -> None:
    dropped: dict[str, int] = defaultdict(int)
    for e in episodes:
        dropped[e.behaviour] += e.insider_drops > 0
        dropped["all"] += e.insider_drops > 0
    current = None
    for line in lines:
        if line["behaviour"] != current:
            current = line["behaviour"]
            print(
                f"\n**{current}**: {line['episodes']} episodes, insider "
                f"dropped data in {dropped[current]}\n"
            )
            print("| statistic | attacked − twin | placebo − twin |")
            print("|---|---|---|")
        print(f"| {line['stat']} | {_fmt(line['attack'])} | {_fmt(line['placebo'])} |")


def main(argv: list[str] | None = None) -> int:
    """Run each seed's attacked field beside its twin and placebo, and print
    the report."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=120)
    parser.add_argument("--first-seed", type=int, default=100)
    parser.add_argument(
        "--placement", choices=("central", "uniform"), default="central"
    )
    parser.add_argument("--end", type=float, default=60.0)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument(
        "--dropped-only",
        action="store_true",
        help="report only the episodes whose insider withheld data",
    )
    args = parser.parse_args(argv)

    from wayfinder_sim.randomise import AttackRanges, TrafficRanges, draw_field

    attack = AttackRanges(onset_s=(ONSET_S, ONSET_S), placement=args.placement)
    seeds = range(args.first_seed, args.first_seed + args.seeds)
    episodes = [
        run_episode(
            draw_field(seed, attack=attack, traffic=TrafficRanges()),
            end_s=args.end,
            interval_s=args.interval,
        )
        for seed in seeds
    ]
    if args.dropped_only:
        episodes = [e for e in episodes if e.insider_drops > 0]
    print(
        f"seeds {seeds.start}–{seeds.stop - 1}, {args.placement} insider from "
        f"{ONSET_S:.0f} s, default TrafficRanges; pooled every "
        f"{args.interval:g} s from onset to {args.end:.0f} s"
        + ("; episodes whose insider withheld data" if args.dropped_only else "")
    )
    _print(report(episodes), episodes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
