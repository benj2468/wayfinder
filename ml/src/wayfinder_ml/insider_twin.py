"""What an insider changes in what the routers can observe.

Roadmap 2.2's baseline (`attack_baseline`) found that a next-hop model over
today's features does not find the oracle's slot more often than
`argmax(tq)` on the rows an insider moved, and left open whether that is
because the features carry no signal or because the model saw too few such
rows to learn it. This settles it for the fields that baseline runs on, and
needs no model to do so.

Each attacked field is run beside its **honest twin**: the same `FieldDraw`
with its insiders removed (`honest_twin`). The two share the seed, the radios,
the mobility and the channel, so until the insider turns they are the same
simulation, and after it turns anything that differs is the attack's doing.
At every sampled instant the two meshes' router-observable state is compared
exactly (`same_observation`): every row's candidate features, which slots hold
a candidate, and the context features, over every router and destination. The
oracle's label is left out, because it is ground truth that no router sees.

Where the two are equal, no function of those features (any model, trained
on any amount of data) can tell the attacked mesh from the honest one at that
instant, so every row the attack moved there (`attack.affected`) is
**unobservable**. That is the report's last column.

`random_field`'s drawn fields carry no data traffic (`FieldDraw.
build_simulation` starts no stream), so an insider that only withholds data
has nothing to withhold. A selective forwarder or a grayhole therefore leaves
the routers' state bit for bit the same as its twin's, while the oracle,
which prices what a route through it *would* lose, still moves its label.
A blackhole goes silent and is seen. Comparing with traffic is not done here:
the twins then also diverge through the shared noise stream (fewer frames on
the air draw fewer fading samples), so a difference there is not an attack
signature without a statistical test.

    uv run python -m wayfinder_ml.insider_twin --seeds 120 --first-seed 100

Needs the simulator, not torch.
"""

from __future__ import annotations

import argparse
import dataclasses
from collections import defaultdict
from typing import Any

import numpy as np

from . import attack
from .generate import _advance, _instants, sample_attacked, sample_instant
from .schema import FeatureBatch

ONSET_S = 20.0
"""When the insider turns: `attack_baseline.ONSET_S`, so the two reports run
on the same episodes."""


def same_observation(a: FeatureBatch, b: FeatureBatch) -> bool:
    """Whether every router-visible part of two samples is equal: the same
    rows, the same candidate slots filled, and the same candidate and context
    features, exactly. `label` and `cost` are the oracle's and are ignored."""
    return (
        a.rows == b.rows
        and np.array_equal(a.mask, b.mask)
        and np.array_equal(a.candidates, b.candidates)
        and np.array_equal(a.context, b.context)
    )


def honest_twin(field: Any) -> Any:
    """`field` with no radio captured: the same seed, radios, mobility and
    channel (`randomise.draw_field` draws the attack from its own stream, so
    removing it moves nothing else)."""
    return dataclasses.replace(field, insiders=())


@dataclasses.dataclass(frozen=True)
class TwinTrace:
    """One attacked field compared with its honest twin, instant by instant."""

    seed: int
    behaviour: str
    """The insiders' behaviours, sorted and comma-joined."""
    onset_s: float
    """When the first insider turned."""
    instants: np.ndarray
    """`(k,)` the sampled times, in seconds."""
    differs: np.ndarray
    """`(k,)` bool: whether the two meshes' router-visible state differed."""
    moved: np.ndarray
    """`(k,)` how many rows the attack moved the label on, in the attacked
    mesh (`attack.affected`)."""

    @property
    def _post(self) -> np.ndarray:
        return self.instants >= self.onset_s

    @property
    def pre_onset_differences(self) -> int:
        """Instants before onset at which the twins differed. Zero unless the
        twin is not the same simulation, which would void the comparison."""
        return int((self.differs & ~self._post).sum())

    @property
    def post_onset_instants(self) -> int:
        """Instants sampled from onset on."""
        return int(self._post.sum())

    @property
    def post_onset_differences(self) -> int:
        """Of those, how many the twins differed at."""
        return int((self.differs & self._post).sum())

    @property
    def moved_rows(self) -> int:
        """Rows the attack moved the label on, over the episode."""
        return int(self.moved.sum())

    @property
    def unobservable_moved_rows(self) -> int:
        """Of `moved_rows`, those sampled at an instant when the attacked mesh
        looked exactly like its twin: rows no model over router state can
        catch the insider on."""
        return int(self.moved[~self.differs].sum())


def trace(
    field: Any, *, duration_s: float, interval_s: float, warmup_s: float
) -> TwinTrace:
    """Run `field` and its honest twin in lockstep and compare them at each
    of `generate.episode_rows`' instants."""
    if not field.insiders:
        raise ValueError(f"seed {field.seed} has no insider to compare against")
    attacked = field.build_simulation()
    twin = honest_twin(field).build_simulation()
    instants = _instants(
        duration_s=duration_s, interval_s=interval_s, warmup_s=warmup_s
    )
    differs, moved = [], []
    for t_s in instants:
        _advance(attacked, t_s)
        _advance(twin, t_s)
        rows = sample_attacked(attacked)
        differs.append(not same_observation(rows.batch, sample_instant(twin)))
        moved.append(int(attack.affected(rows.batch, rows.honest_label).sum()))
    return TwinTrace(
        seed=field.seed,
        behaviour=",".join(sorted({i.behaviour for i in field.insiders})),
        onset_s=min(i.at_s for i in field.insiders),
        instants=np.asarray(instants, float),
        differs=np.asarray(differs, bool),
        moved=np.asarray(moved, np.int64),
    )


_SUMS = (
    "pre_onset_differences",
    "post_onset_instants",
    "post_onset_differences",
    "moved_rows",
    "unobservable_moved_rows",
)


def report(traces: list[TwinTrace]) -> list[dict[str, object]]:
    """One line per behaviour, and one for all of them: how many episodes
    ever differed from their twin after onset, and the `TwinTrace` counts
    summed."""
    by_behaviour: dict[str, list[TwinTrace]] = defaultdict(list)
    for t in traces:
        by_behaviour[t.behaviour].append(t)
    lines = []
    for behaviour, group in sorted(by_behaviour.items()) + [("all", traces)]:
        line: dict[str, object] = {
            "behaviour": behaviour,
            "episodes": len(group),
            "episodes_differing": sum(t.post_onset_differences > 0 for t in group),
        }
        line.update({name: sum(getattr(t, name) for t in group) for name in _SUMS})
        lines.append(line)
    return lines


def _print(lines: list[dict[str, object]]) -> None:
    print(
        "| insider | episodes | differ after onset | instants differing "
        "| rows moved | moved rows unobservable | differ before onset |"
    )
    print("|" + "---|" * 7)
    for line in lines:
        moved = line["moved_rows"]
        hidden = line["unobservable_moved_rows"]
        share = f" ({100 * hidden / moved:.1f}%)" if moved else ""
        print(
            f"| {line['behaviour']} | {line['episodes']} "
            f"| {line['episodes_differing']} "
            f"| {line['post_onset_differences']} / {line['post_onset_instants']} "
            f"| {moved} | {hidden}{share} | {line['pre_onset_differences']} |"
        )


def main(argv: list[str] | None = None) -> int:
    """Compare each seed's attacked field with its honest twin and print the
    report."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=120)
    parser.add_argument("--first-seed", type=int, default=100)
    parser.add_argument(
        "--placement", choices=("central", "uniform"), default="central"
    )
    parser.add_argument("--duration", type=float, default=120.0)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--warmup", type=float, default=10.0)
    args = parser.parse_args(argv)

    from wayfinder_sim.randomise import AttackRanges, draw_field

    ranges = AttackRanges(onset_s=(ONSET_S, ONSET_S), placement=args.placement)
    seeds = range(args.first_seed, args.first_seed + args.seeds)
    traces = [
        trace(
            draw_field(seed, attack=ranges),
            duration_s=args.duration,
            interval_s=args.interval,
            warmup_s=args.warmup,
        )
        for seed in seeds
    ]
    print(
        f"seeds {seeds.start}–{seeds.stop - 1}, {args.placement} insider from "
        f"{ONSET_S:.0f} s, no traffic; {args.duration:.0f} s at "
        f"{args.interval:g} s after {args.warmup:g} s warmup\n"
    )
    _print(report(traces))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
