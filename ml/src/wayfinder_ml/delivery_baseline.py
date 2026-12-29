"""What design 46's delivery reports add to the next-hop model.

`attack_baseline` found that a model over adverts alone cannot catch a relay
that forwards them and drops data. Schema version 6 gives the model the
router's own delivery ledger (`delivery`, `delivery_judged`). This measures
what that buys, on attacked `random_field` fields that carry traffic and whose
radios track it (`Node.track_data`).

Only rows where the ledger has judged at least one candidate are used, to train
and to test: elsewhere the new columns are constant, and those rows are nearly
all of a mesh's. Four policies choose on the same held-out rows:

- `argmax(tq)`, what the router does;
- the hand-written rule of `failing_rule`, so that a model has to beat
  something a router could do without one;
- the model trained with the delivery columns blanked (`without_delivery`);
- the model trained with them.

A pick is scored by the share of packets its path delivers according to the
oracle, `exp(-cost)`. That assumes every later hop routes as the oracle would,
so it ranks picks and does not predict what a mesh steered by them delivers
(README, "Steering a live mesh", is what happens when the two are confused).

    uv run python -m wayfinder_ml.delivery_baseline --jobs 3

Needs the simulator and torch, like `attack_baseline`.
"""

from __future__ import annotations

import argparse
import dataclasses
import math
import random
from collections import defaultdict
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor

import numpy as np

from . import attack, stats
from .attack_baseline import ONSET_S
from .generate import AttackedRows, attacked_episode_rows
from .schema import CANDIDATE_FEATURES, LOG_SCALE, NO_LABEL, FeatureBatch, concat

_TQ = CANDIDATE_FEATURES.index("tq")
_DELIVERY = CANDIDATE_FEATURES.index("delivery")
_JUDGED = CANDIDATE_FEATURES.index("delivery_judged")

FAILING_BELOW = 0.5
"""The rule acts on a hop delivering less than this, the ratio at which the
router raises its alarm (`ALARM_LOST` in `libs/wayfinder/src/delivery.rs`)."""

FAILING_MIN_JUDGED = 16
"""And only once it has judged this many frames (`sim`'s `ALARM_MIN_JUDGED`)."""

WARMUP_S = 15.0
"""First sampled instant: streams start at 10 s, so the first ratios exist."""

BOOTSTRAP = 10_000


def judged_rows(batch: FeatureBatch) -> np.ndarray:
    """Rows where the ledger holds a ratio for at least one candidate."""
    return (batch.mask & (batch.candidates[..., _JUDGED] > 0)).any(axis=1)


def without_delivery(batch: FeatureBatch) -> FeatureBatch:
    """`batch` as a router that tracks nothing would have written it."""
    candidates = batch.candidates.copy()
    candidates[..., _DELIVERY] = np.where(batch.mask, 1.0, 0.0)
    candidates[..., _JUDGED] = 0.0
    return dataclasses.replace(batch, candidates=candidates)


def failing_rule(batch: FeatureBatch) -> np.ndarray:
    """`argmax(tq)`, with the TQ of a hop the ledger calls failing scaled by its
    ratio. `NO_LABEL` for a row with no candidate, as `stats.baseline_choice`."""
    judged = np.expm1(batch.candidates[..., _JUDGED] * LOG_SCALE)
    ratio = batch.candidates[..., _DELIVERY]
    # Half a frame of slack: the count went through float32 and a logarithm.
    failing = (ratio < FAILING_BELOW) & (judged > FAILING_MIN_JUDGED - 0.5)
    candidates = batch.candidates.copy()
    candidates[..., _TQ] *= np.where(failing, ratio, 1.0)
    return stats.baseline_choice(dataclasses.replace(batch, candidates=candidates))


def delivered(choice: np.ndarray, batch: FeatureBatch) -> np.ndarray:
    """Per row, the share of packets the oracle expects the picked path to
    deliver; 0 where the pick leads nowhere or there was nothing to pick."""
    picked = batch.cost[np.arange(batch.rows), np.maximum(choice, 0)]
    return np.where(choice == NO_LABEL, 0.0, np.exp(-picked))


def paired_gain(
    a: Sequence[np.ndarray], b: Sequence[np.ndarray]
) -> tuple[float, float, float]:
    """Mean over episodes of `a`'s mean minus `b`'s, with a 95% bootstrap
    interval over episodes. Rows of one episode are not independent, so an
    episode counts once however many rows it has."""
    gains = [float(x.mean() - y.mean()) for x, y in zip(a, b, strict=True)]
    rng = random.Random(0)
    means = sorted(
        math.fsum(rng.choices(gains, k=len(gains))) / len(gains)
        for _ in range(BOOTSTRAP)
    )
    return (
        math.fsum(gains) / len(gains),
        means[int(0.025 * BOOTSTRAP)],
        means[int(0.975 * BOOTSTRAP)],
    )


@dataclasses.dataclass(frozen=True)
class Episode:
    """One field's judged rows and its insider's behaviour."""

    seed: int
    behaviour: str
    rows: AttackedRows


def run_episode(job: tuple[int, float, float]) -> Episode:
    """Draw and run one attacked, tracked field: `(seed, end_s, interval_s)`."""
    from wayfinder_sim.randomise import AttackRanges, TrafficRanges, draw_field

    seed, end_s, interval_s = job
    field = draw_field(
        seed,
        attack=AttackRanges(onset_s=(ONSET_S, ONSET_S), placement="central"),
        traffic=TrafficRanges(streams=(4, 12), rate_hz=(2.0, 5.0)),
    )
    rows = attacked_episode_rows(
        field.build_simulation(track_data=True),
        duration_s=end_s,
        interval_s=interval_s,
        warmup_s=WARMUP_S,
    )
    keep = judged_rows(rows.batch)
    return Episode(
        seed,
        field.insiders[0].behaviour,
        AttackedRows(_take(rows.batch, keep), rows.honest_label[keep]),
    )


def _take(batch: FeatureBatch, keep: np.ndarray) -> FeatureBatch:
    return FeatureBatch(
        **{
            f.name: getattr(batch, f.name)[keep]
            for f in dataclasses.fields(FeatureBatch)
        }
    )


def main(argv: list[str] | None = None) -> int:
    """Generate, train both models, print the held-out comparison."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--first-seed", type=int, default=100)
    parser.add_argument("--seeds", type=int, default=120)
    parser.add_argument("--train-seeds", type=int, default=80)
    parser.add_argument("--duration", type=float, default=80.0)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--train-seed", type=int, default=0)
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args(argv)
    if not 0 < args.train_seeds < args.seeds:
        parser.error("--train-seeds must leave at least one held-out seed")

    first, split = args.first_seed, args.first_seed + args.train_seeds
    jobs = [
        (seed, args.duration, args.interval)
        for seed in range(first, first + args.seeds)
    ]
    with ProcessPoolExecutor(args.jobs) as pool:
        episodes = [e for e in pool.map(run_episode, jobs) if e.rows.batch.rows]

    import torch

    from .train import choose, train

    device = torch.device("cpu")
    training = concat([e.rows.batch for e in episodes if e.seed < split])
    held_out = [e for e in episodes if e.seed >= split]
    fit = {"epochs": args.epochs, "device": device, "seed": args.train_seed}
    blind = train(without_delivery(training), **fit)
    informed = train(training, **fit)
    policies = {
        "argmax(tq)": stats.baseline_choice,
        "rule": failing_rule,
        "model, adverts only": lambda b: choose(
            blind, without_delivery(b), device=device
        ),
        "model, with delivery": lambda b: choose(informed, b, device=device),
    }

    print(
        f"trained on {training.rows} judged rows of seeds {first}-{split - 1}; "
        f"held out {len(held_out)} episodes of seeds {split}-{first + args.seeds - 1}"
    )
    groups: dict[str, list[Episode]] = defaultdict(list)
    for e in held_out:
        groups[e.behaviour].append(e)
    for behaviour, group in [*sorted(groups.items()), ("all", held_out)]:
        _print(behaviour, group, policies)
    return 0


def _pct(share: float, rows: np.ndarray) -> str:
    # A group with no rows has no share to print; "0.0%" would read as one.
    return f"{share:.1%}" if rows.any() else "–"


def _print(behaviour: str, group: list[Episode], policies) -> None:
    batch = concat([e.rows.batch for e in group])
    honest = np.concatenate([e.rows.honest_label for e in group])
    moved = attack.affected(batch, honest)
    print(
        f"\n{behaviour}: {len(group)} episodes, {batch.rows} rows, "
        f"{int(moved.sum())} moved\n"
        "| policy | right on moved | misled | right on the rest | delivers "
        "| against argmax(tq) |\n|---|---|---|---|---|---|"
    )
    worth = {
        name: [delivered(pick(e.rows.batch), e.rows.batch) for e in group]
        for name, pick in policies.items()
    }
    for name, pick in policies.items():
        choice = pick(batch)
        on_moved = attack.score(choice, batch, honest, moved)
        rest = attack.score(choice, batch, honest, ~moved)
        gain, low, high = paired_gain(worth[name], worth["argmax(tq)"])
        share = np.mean([w.mean() for w in worth[name]])
        print(
            f"| {name} | {_pct(on_moved.agreement, moved)} "
            f"| {_pct(on_moved.misled_share, moved)} "
            f"| {rest.agreement:.1%} | {share:.1%} "
            f"| {100 * gain:+.1f} [{100 * low:+.1f}, {100 * high:+.1f}] |"
        )
    for name, against in (
        ("model, with delivery", "model, adverts only"),
        ("model, with delivery", "rule"),
    ):
        gain, low, high = paired_gain(worth[name], worth[against])
        print(
            f"{name} minus {against}: "
            f"{100 * gain:+.1f} [{100 * low:+.1f}, {100 * high:+.1f}]"
        )


if __name__ == "__main__":
    raise SystemExit(main())
