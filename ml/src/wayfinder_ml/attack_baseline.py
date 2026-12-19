"""Roadmap 2.2's baseline: the next-hop model trained on OGM features alone,
measured on the rows an insider moved the right answer for.

This is a baseline, not the fix. Every feature the model reads is control-plane
state (TQ, link quality, OGM cadence and staleness), and a selective forwarder
relays OGMs faithfully while dropping data, so the expectation is that no
model over these features catches it. The point is to measure where it fails
and why, which is what says what design 46's data-plane signal must add.

What it runs: `random_field`'s attacked fields (`randomise.draw_field` with one
insider from `ONSET_S`), episode by episode. The first seeds train the model,
the rest are held out, so no held-out row shares an episode with a training
row. For each insider behaviour it reports, on the held-out episodes, the
agreement of `argmax(tq)` and of the model with the oracle, split into the rows
the attack moved (`attack.affected`) and the rest; how often each policy was
misled into the poisoned slot; and the mean feature gap between the poisoned
slot and the oracle's.

    uv run python -m wayfinder_ml.attack_baseline --seeds 60 --train-seeds 40

Needs the simulator *and* torch, so it runs in this checkout with the `train`
extra installed (README, "Installing torch").
"""

from __future__ import annotations

import argparse
import dataclasses
from collections import defaultdict

import numpy as np

from . import attack, stats
from .generate import AttackedRows, attacked_episode_rows
from .schema import CANDIDATE_FEATURES, concat

ONSET_S = 20.0
"""When the insider turns, matching `random_field.ATTACK`: after a typical
field has converged, so an episode holds the same relay honest and then not."""

PLACEMENTS = ("central", "uniform")
"""`randomise.PLACEMENTS`. `central` is the default here because a uniform
insider lies on no start-time best path in 82 of 200 fields
(`AttackRanges.placement`), which leaves little to measure."""

GAP_FEATURES = CANDIDATE_FEATURES
"""The candidate features whose mean poisoned-minus-oracle gap the report
prints: all of them, so a claim about what the features cannot tell apart is
checked against every input the model sees per slot, not a chosen few."""


@dataclasses.dataclass(frozen=True)
class AttackedEpisode:
    """One field's rows and the behaviour of the insider drawn onto it."""

    seed: int
    behaviour: str
    rows: AttackedRows


def generate(
    seeds: range,
    *,
    placement: str,
    duration_s: float,
    interval_s: float,
    warmup_s: float,
) -> list[AttackedEpisode]:
    """Draw and run one attacked field per seed."""
    from wayfinder_sim.randomise import AttackRanges, draw_field

    ranges = AttackRanges(onset_s=(ONSET_S, ONSET_S), placement=placement)
    episodes = []
    for seed in seeds:
        field = draw_field(seed, attack=ranges)
        behaviour = ",".join(sorted({i.behaviour for i in field.insiders})) or "none"
        episodes.append(
            AttackedEpisode(
                seed=seed,
                behaviour=behaviour,
                rows=attacked_episode_rows(
                    field.build_simulation(),
                    duration_s=duration_s,
                    interval_s=interval_s,
                    warmup_s=warmup_s,
                ),
            )
        )
    return episodes


def report(held_out: list[AttackedEpisode], choose_model) -> list[dict[str, object]]:
    """One line per behaviour (and one for all of them): the numbers the
    module docstring lists, over `held_out`'s rows.

    `choose_model(batch)` returns the model's slot per row. Taken as a callable
    so this function needs neither torch nor a trained model to test.
    """
    by_behaviour: dict[str, list[AttackedEpisode]] = defaultdict(list)
    for episode in held_out:
        by_behaviour[episode.behaviour].append(episode)
    groups = sorted(by_behaviour.items()) + [("all", held_out)]

    lines = []
    for behaviour, episodes in groups:
        batch = concat([e.rows.batch for e in episodes])
        honest = np.concatenate([e.rows.honest_label for e in episodes])
        moved = attack.affected(batch, honest)
        everywhere = np.ones(batch.rows, bool)
        baseline = stats.baseline_choice(batch)
        model = choose_model(batch)
        gap = attack.feature_gap(batch, honest, everywhere)
        lines.append(
            {
                "behaviour": behaviour,
                "episodes": len(episodes),
                "baseline_moved": attack.score(baseline, batch, honest, moved),
                "model_moved": attack.score(model, batch, honest, moved),
                "baseline_rest": attack.score(baseline, batch, honest, ~moved),
                "model_rest": attack.score(model, batch, honest, ~moved),
                "tq_favours_poisoned": attack.tq_favours_poisoned(
                    batch, honest, everywhere
                ),
                "gap": {name: gap.get(name) for name in GAP_FEATURES},
            }
        )
    return lines


def _print(lines: list[dict[str, object]]) -> None:
    def pct(x: float, rows: int = 1) -> str:
        # A group with no rows has no share to print; "0.0%" would read as one.
        return "–" if rows == 0 else f"{100 * x:.1f}%"

    print(
        "| insider | episodes | rows moved | argmax(tq) on moved | model on moved "
        "| argmax(tq) misled | model misled | argmax(tq) on rest | model on rest "
        "| poisoned TQ ≥ oracle's | gap " + " / ".join(GAP_FEATURES) + " |"
    )
    print("|" + "---|" * 11)
    for line in lines:
        bm, mm = line["baseline_moved"], line["model_moved"]
        br, mr = line["baseline_rest"], line["model_rest"]
        gap = line["gap"]
        gaps = " / ".join("–" if gap[n] is None else f"{gap[n]:+.3f}" for n in gap)
        print(
            f"| {line['behaviour']} | {line['episodes']} | {bm.rows} "
            f"| {pct(bm.agreement, bm.rows)} | {pct(mm.agreement, mm.rows)} "
            f"| {pct(bm.misled_share, bm.rows)} | {pct(mm.misled_share, mm.rows)} "
            f"| {pct(br.agreement)} ({br.rows}) | {pct(mr.agreement)} "
            f"| {pct(line['tq_favours_poisoned'], bm.rows)} | {gaps} |"
        )


def main(argv: list[str] | None = None) -> int:
    """Generate, train on the first seeds, report on the rest."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=60)
    parser.add_argument("--train-seeds", type=int, default=40)
    parser.add_argument("--first-seed", type=int, default=0)
    parser.add_argument("--placement", choices=PLACEMENTS, default="central")
    parser.add_argument("--duration", type=float, default=120.0)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--warmup", type=float, default=10.0)
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--train-seed", type=int, default=0)
    args = parser.parse_args(argv)
    if not 0 < args.train_seeds < args.seeds:
        parser.error("--train-seeds must leave at least one held-out seed")

    import torch

    from .train import choose, train

    seeds = range(args.first_seed, args.first_seed + args.seeds)
    episodes = generate(
        seeds,
        placement=args.placement,
        duration_s=args.duration,
        interval_s=args.interval,
        warmup_s=args.warmup,
    )
    training, held_out = episodes[: args.train_seeds], episodes[args.train_seeds :]

    device = torch.device("cpu")
    model = train(
        concat([e.rows.batch for e in training]),
        epochs=args.epochs,
        device=device,
        seed=args.train_seed,
    )

    print(
        f"seeds {seeds.start}–{seeds.stop - 1}, {args.placement} insider from "
        f"{ONSET_S:.0f} s; trained on {len(training)} episodes, "
        f"held out {len(held_out)}; {args.duration:.0f} s at "
        f"{args.interval:g} s after {args.warmup:g} s warmup; "
        f"{args.epochs} epochs, torch seed {args.train_seed}\n"
    )
    _print(report(held_out, lambda batch: choose(model, batch, device=device)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
