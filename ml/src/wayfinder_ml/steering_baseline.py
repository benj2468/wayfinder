"""Does the learned next hop deliver more packets? The model steering a live
simulated mesh, against the router's own choice on the same fields.

Trains `NextHopScorer` on drawn fields, then runs held-out fields once per
policy with data streams on them and counts what arrives. Every policy sees
the same radios, routes of movement and streams for a seed, so policies are
compared field by field: the table gives each one's change in delivery against
`router`, with a 95% interval from resampling fields.

    uv run python -m wayfinder_ml.steering_baseline

The policies:

- `router`: nothing steers. The baseline.
- `tq`: steered by the router's own rule (`steering.by_tq`). Its gap to
  `router` is what steering from outside costs.
- `model`: the scorer trained as `wayfinder-ml train` does, on the oracle's
  next hop.
- `model, lost delivery`: the same network on the delivery its pick loses
  (`train.loop`'s `"regret"` objective), so near ties stop mattering.
- `model, lost delivery, on-policy`: the previous one retrained after adding
  episodes it steered itself, so it has seen the states its picks cause.
- `design 41`: the best hand-written metric on settled regret, read off the
  true channel (`steering.by_design_41`).
- `best path, held or not`: each node picks the neighbour with the best true
  path, though that neighbour may not hold it. What labels before schema
  version 4 taught.
- `best held path`: the best path the routers hold between them: the ceiling
  for re-ranking their candidates, and what the labels teach now.
- `counted link`: the best held path when each link's delivery is the share of
  the neighbour's OGMs a node heard (`link_delivery`). No model.
- `learned link`: the same with the delivery a small network reads off that
  count and the link's signal quality (`train.links`).

The last two use only what nodes hear, but combine it along a path instantly
(`steering.by_links`).

`best path` is not a run: it is the mean delivery of the truly best path at
each packet's send time, whether or not any router holds it.

Needs the simulator and torch (README, "Installing torch").
"""

from __future__ import annotations

import argparse
import dataclasses
import math
from collections.abc import Callable, Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
from wayfinder_sim.randomise import (
    FadingRanges,
    FieldDraw,
    FieldRanges,
    TrafficRanges,
    draw_field,
)
from wayfinder_sim.traffic import FATES

from . import steering
from .generate import LABEL_COST, labelling_graph, sample_instant
from .link_delivery import EVIDENCE, LinkEvidence
from .link_trend_baseline import MOBILE
from .oracle import Edge, costs_to
from .schema import FeatureBatch, concat

FIELDS: dict[str, FieldRanges] = {
    "default": FieldRanges(),
    "deep": FieldRanges(tx_power_dbm=(14.0, 14.0), side_m=(1200.0, 1500.0)),
    "mobile": MOBILE,
    "faded": FieldRanges(noise_sigma_db=(0.5, 1.5)),
}
"""The held-out populations: `FieldRanges`' defaults (mostly one or two hops),
`mobility_sweep`'s deep fields (three to seven), default fields where every
radio moves at 10 to 25 m/s, and default fields with fades that last (design
57), where a link's signal swings around what it delivers on average."""

TRAIN_FIELDS = ("default", "deep", "mobile")
"""What the models learn from. Not `faded`, which so tests them on radios
unlike any they saw."""

TRAFFIC = TrafficRanges(streams=(8, 8), rate_hz=(2.0, 2.0), start_s=(20.0, 20.0))
"""Eight streams a field, from after convergence: enough pairs that a field's
delivery is not one route's luck."""

DURATION_S = 80.0
"""One minute of traffic after the 20 s warmup."""

ROUTER = "router"
TQ = "tq"
MODEL = "model"
MODEL_REGRET = "model, lost delivery"
MODEL_ON_POLICY = "model, lost delivery, on-policy"
DESIGN_41 = "design 41"
ANY_PATH = "best path, held or not"
BEST_HELD = "best held path"
COUNTED_LINK = "counted link"
LEARNED_LINK = "learned link"
POLICIES = (
    ROUTER,
    TQ,
    MODEL,
    MODEL_REGRET,
    MODEL_ON_POLICY,
    DESIGN_41,
    ANY_PATH,
    BEST_HELD,
    COUNTED_LINK,
    LEARNED_LINK,
)


@dataclasses.dataclass(frozen=True)
class Episode:
    """What one field's streams met under one policy."""

    field: str
    policy: str
    seed: int
    fates: dict[str, int]
    transmissions: int
    """Times any radio sent a stream packet: the airtime the routes cost."""
    best_path: float
    """Mean delivery of the truly best path at each packet's send time."""

    @property
    def sent(self) -> int:
        """Packets offered, those with no route included."""
        return sum(self.fates.values())

    @property
    def delivery(self) -> float:
        """Share of the packets offered that arrived."""
        return self.fates["delivered"] / self.sent


def model_policy(weights: Path) -> steering.Policy:
    """The scorer saved at `weights`, as a policy."""
    import torch

    from .train.loop import choose
    from .train.model import NextHopScorer

    torch.set_num_threads(1)  # One process per core already.
    model = NextHopScorer()
    model.load_state_dict(torch.load(weights, weights_only=True))
    device = torch.device("cpu")
    return lambda instant: choose(model, instant.batch, device=device)


def link_policy(weights: Path | None) -> steering.Policy:
    """Steer by each link's estimated delivery: the estimator saved at
    `weights`, or with `None` the plain count. Holds one run's evidence, so
    every run needs its own."""
    evidence = LinkEvidence()

    def counted(instant: steering.Instant) -> dict[Edge, float]:
        return {e: evidence.heard_ratio(e) for e in evidence.see(instant.snapshots)}

    if weights is None:
        return steering.by_links(counted)

    import torch

    from .train.links import LinkEstimator

    torch.set_num_threads(1)
    model = LinkEstimator()
    model.load_state_dict(torch.load(weights, weights_only=True))

    def learned(instant: steering.Instant) -> dict[Edge, float]:
        rows = evidence.see(instant.snapshots)
        if not rows:
            return {}
        estimates = model.delivery(np.stack(list(rows.values())))
        return dict(zip(rows, estimates.tolist(), strict=True))

    return steering.by_links(learned)


def policy_named(name: str, models: Path) -> steering.Policy | None:
    """The policy `name` of `POLICIES`, or `None` for the unsteered router."""
    if name == ROUTER:
        return None
    if name in _PRIVILEGED:
        return _PRIVILEGED[name]
    if name == COUNTED_LINK:
        return link_policy(None)
    if name == LEARNED_LINK:
        return link_policy(models / _WEIGHTS[name])
    return model_policy(models / _WEIGHTS[name])


_PRIVILEGED: dict[str, steering.Policy] = {
    TQ: steering.by_tq,
    DESIGN_41: steering.by_design_41,
    ANY_PATH: steering.by_any_path,
    BEST_HELD: steering.by_truth,
}
_WEIGHTS = {
    MODEL: "choice.pt",
    MODEL_REGRET: "regret.pt",
    MODEL_ON_POLICY: "on_policy.pt",
    LEARNED_LINK: "links.pt",
}


def _draw(field: str, seed: int, traffic: TrafficRanges | None = None) -> FieldDraw:
    fading = FadingRanges() if field == "faded" else None
    return draw_field(seed, FIELDS[field], traffic=traffic, fading=fading)


def run_episode(field: str, policy: str, seed: int, models: Path) -> Episode:
    """Run one held-out field under one policy and count its packets."""
    sim = _draw(field, seed, TRAFFIC).build_simulation()
    chosen = policy_named(policy, models)
    if chosen is not None:
        steering.steer(sim, chosen)

    best: list[float] = []

    def note_best() -> None:
        graph = labelling_graph(sim, sim.node_names)
        best.extend(
            math.exp(-costs_to(graph, f.dest, LABEL_COST).get(f.src, math.inf))
            for f in sim.flows
        )

    # Reading the truth draws from its own stream, so this changes nothing.
    sim.every(1.0, note_best, start_s=TRAFFIC.start_s[0])
    sim.run(until_s=DURATION_S)

    fates = dict.fromkeys(FATES, 0)
    transmissions = 0
    # The last second's packets may still be on their way at the end.
    end_s = DURATION_S - 1.0
    for flow in sim.flows:
        for fate, count in flow.fates(None, end_s).items():
            fates[fate] += count
        transmissions += sum(len(flow.hops(s)) for s, t in flow.sent if t <= end_s)
    return Episode(field, policy, seed, fates, transmissions, float(np.mean(best)))


def training_rows(field: str, seed: int, steer_by: Path | None) -> FeatureBatch:
    """One training field's labelled rows, one instant every 2 s, optionally
    while the scorer at `steer_by` steers it. No traffic: the features are
    control-plane state."""
    sim = _draw(field, seed).build_simulation()
    if steer_by is not None:
        steering.steer(sim, model_policy(steer_by))
    out = []
    for t_s in np.arange(10.0, DURATION_S + 0.1, 2.0):
        sim.env.run(until=t_s * 1000.0)
        out.append(sample_instant(sim))
    return concat(out)


def training_links(field: str, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """One training field's links every 2 s from 10 s on: the evidence each
    node holds and each link's true delivery."""
    sim = _draw(field, seed).build_simulation()
    evidence = LinkEvidence()
    rows: list[np.ndarray] = []
    labels: list[float] = []

    def look() -> None:
        instant = steering.observe(sim)
        seen = evidence.see(instant.snapshots)
        t_s = sim.env.now / 1000.0
        if t_s >= 10.0 and t_s % 2.0 == 0.0:
            truth = instant.truth()
            rows.extend(seen.values())
            labels.extend(truth.get(edge, 0.0) for edge in seen)

    # As often as `steer` looks, so the counts mean the same.
    sim.every(steering.PERIOD_S, look)
    sim.run(until_s=DURATION_S)
    if not rows:
        return np.empty((0, len(EVIDENCE)), np.float32), np.empty(0, np.float32)
    return np.stack(rows), np.array(labels, dtype=np.float32)


def train_link_estimator(pool: ProcessPoolExecutor, seeds: range, models: Path) -> None:
    """Fit the link estimator on `seeds` of every `TRAIN_FIELDS`."""
    import torch

    from .train.links import fit_links

    jobs = [(f, s) for f in TRAIN_FIELDS for s in seeds]
    parts = list(pool.map(training_links, *zip(*jobs, strict=True)))
    evidence = np.concatenate([x for x, _ in parts])
    delivery = np.concatenate([y for _, y in parts])
    model = fit_links(evidence, delivery)
    torch.save(model.state_dict(), models / _WEIGHTS[LEARNED_LINK])
    counted = evidence[:, EVIDENCE.index("heard_ratio")]
    print(
        f"{LEARNED_LINK}: {len(evidence)} rows; mean error in delivery "
        f"{np.abs(model.delivery(evidence) - delivery).mean():.3f}, "
        f"counting alone {np.abs(counted - delivery).mean():.3f}"
    )


def train_models(
    pool: ProcessPoolExecutor, seeds: range, models: Path, epochs: int
) -> None:
    """Fit the three next-hop scorers on `seeds` of every `TRAIN_FIELDS`."""
    import torch

    from .train.loop import evaluate, train

    jobs = [(f, s) for f in TRAIN_FIELDS for s in seeds]

    def rows(steer_by: Path | None) -> FeatureBatch:
        parts = pool.map(
            training_rows, *zip(*jobs, strict=True), [steer_by] * len(jobs)
        )
        return concat(list(parts))

    def fit(batch: FeatureBatch, objective: str, name: str) -> None:
        model = train(batch, epochs=epochs, objective=objective)
        torch.save(model.cpu().state_dict(), models / _WEIGHTS[name])
        e = evaluate(model, batch, device=torch.device("cpu"))
        print(
            f"{name}: {batch.rows} rows, {e.rows} labelled; on them it agrees with "
            f"the oracle {e.model_agreement:.1%}, argmax(tq) {e.baseline_agreement:.1%}"
        )

    own = rows(None)
    fit(own, "choice", MODEL)
    fit(own, "regret", MODEL_REGRET)
    steered = rows(models / _WEIGHTS[MODEL_REGRET])
    fit(concat([own, steered]), "regret", MODEL_ON_POLICY)


def paired_change(
    episodes: Sequence[Episode],
    baseline: Sequence[Episode],
    value: Callable[[Episode], float] = lambda e: e.delivery,
    *,
    resamples: int = 10_000,
) -> tuple[float, float, float]:
    """`(mean, low, high)` of the per-field change in `value` over `baseline`,
    with a 95% bootstrap interval over fields. Every field counts once."""
    base = {e.seed: value(e) for e in baseline}
    if sorted(base) != sorted(e.seed for e in episodes):
        raise ValueError("the two policies were not run on the same fields")
    change = np.array([value(e) - base[e.seed] for e in episodes])
    draws = np.random.default_rng(0).integers(0, len(change), (resamples, len(change)))
    low, high = np.percentile(change[draws].mean(axis=1), [2.5, 97.5])
    return float(change.mean()), float(low), float(high)


def report(episodes: Sequence[Episode]) -> None:
    """Print one table per field population."""
    for field in dict.fromkeys(e.field for e in episodes):
        here = [e for e in episodes if e.field == field]
        base = [e for e in here if e.policy == ROUTER]
        sent = sum(e.sent for e in base)
        best = np.mean([e.best_path for e in base])
        print(f"\n**{field}**: {len(base)} fields, {sent} packets; ", end="")
        print(f"best path delivers {best:.1%}\n")
        print(
            "| policy | delivered | change vs router (95%) | fields better / worse "
            "| looped | relay had no route | sends per packet |"
        )
        print("|" + "---|" * 7)
        for policy in dict.fromkeys(e.policy for e in here):
            mine = [e for e in here if e.policy == policy]
            mean, low, high = paired_change(mine, base)
            was = {e.seed: e.delivery for e in base}
            up = sum(e.delivery > was[e.seed] for e in mine)
            down = sum(e.delivery < was[e.seed] for e in mine)
            total = sum(e.sent for e in mine)
            looped = sum(e.fates["looped"] for e in mine) / total
            stranded = sum(e.fates["dropped_at_relay"] for e in mine) / total
            change = (
                "–"
                if policy == ROUTER
                else f"{100 * mean:+.1f} ({100 * low:+.1f} to {100 * high:+.1f})"
            )
            print(
                f"| {policy} | {np.mean([e.delivery for e in mine]):.1%} | {change} "
                f"| {up} / {down} | {looped:.2%} | {stranded:.2%} "
                f"| {sum(e.transmissions for e in mine) / total:.2f} |"
            )


def _seeds(text: str) -> range:
    first, last = text.split(":")
    return range(int(first), int(last))


def main(argv: Sequence[str] | None = None) -> None:
    """Train, run every held-out field under every policy, print the tables."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--train-seeds", type=_seeds, default=range(40))
    parser.add_argument("--test-seeds", type=_seeds, default=range(1000, 1040))
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--models", type=Path, default=Path("data/steering-models"))
    parser.add_argument(
        "--reuse-models", action="store_true", help="skip training, load --models"
    )
    parser.add_argument("--policies", nargs="+", choices=POLICIES, default=POLICIES)
    parser.add_argument("--fields", nargs="+", choices=FIELDS, default=list(FIELDS))
    parser.add_argument("--jobs", type=int, default=None, help="default: every core")
    args = parser.parse_args(argv)
    if set(args.train_seeds) & set(args.test_seeds):
        parser.error("--train-seeds and --test-seeds overlap")

    args.models.mkdir(parents=True, exist_ok=True)
    policies = list(dict.fromkeys([ROUTER, *args.policies]))
    with ProcessPoolExecutor(args.jobs) as pool:
        if not args.reuse_models:
            if {MODEL, MODEL_REGRET, MODEL_ON_POLICY} & set(policies):
                train_models(pool, args.train_seeds, args.models, args.epochs)
            if LEARNED_LINK in policies:
                train_link_estimator(pool, args.train_seeds, args.models)
        jobs = [
            (f, p, s, args.models)
            for f in args.fields
            for p in policies
            for s in args.test_seeds
        ]
        report(list(pool.map(run_episode, *zip(*jobs, strict=True))))


if __name__ == "__main__":
    main()
