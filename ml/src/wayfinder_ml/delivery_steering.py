"""Does the delivery-aware next-hop model deliver more in a running mesh?

`delivery_baseline` scores its four policies offline. This lets each choose
next hops in a running simulated mesh and counts the packets that arrive
(wf-pwgl), on the same fields, streams and OGM schedules for every policy.

A policy steers a source's rows for which the router's ledger has judged some
candidate, the only rows `delivery_baseline` trains and scores on. Everything
else, relays included, is left to the router. Picks are refreshed every
`PERIOD_S`, through `PyDriver.prefer_next_hop`, which only this branch has.

- `router`: nothing steers.
- `tq`: the highest TQ, applied from outside. Its gap to `router` is what
  steering itself costs.
- `rule`: `delivery_baseline.failing_rule`, only where a hop is failing.
- `adverts model`, `delivery model`: trained as `delivery_baseline` does,
  without and with the delivery columns.
- `rule, every row`: the same ranking on every judged row, as the models steer.
- `delivery model, failing rows`: that model only where `rule` acts. These two
  compare rule and model with the hook pinning the same rows.
- `label`: the slot with the lowest true cost, what the models are taught.

    uv run python -m wayfinder_ml.delivery_steering --train-seeds 100:300
"""

from __future__ import annotations

import argparse
import dataclasses
import pickle
from collections import defaultdict
from collections.abc import Callable, Sequence
from concurrent.futures import ProcessPoolExecutor
from itertools import repeat
from pathlib import Path
from typing import Any

import numpy as np
from wayfinder_sim.randomise import AttackRanges, FieldDraw, TrafficRanges, draw_field
from wayfinder_sim.traffic import FATES, Flow

from .attack_baseline import ONSET_S
from .delivery_baseline import (
    FAILING_BELOW,
    FAILING_MIN_JUDGED,
    failing_rule,
    judged_rows,
    run_episode,
    without_delivery,
)
from .features import build_batch
from .generate import (
    LABEL_COST,
    costs_via,
    held_graphs,
    labelling_graph,
    router_snapshot,
)
from .oracle import costs_to
from .schema import (
    CANDIDATE_FEATURES,
    LOG_SCALE,
    MAX_PATHS,
    NO_LABEL,
    FeatureBatch,
    concat,
)
from .stats import baseline_choice

PERIOD_S = 0.25
"""How often picks are refreshed: a default node's OGMs come at most every
200 ms."""

DURATION_S = 240.0
"""Three and a half half-lives of a delivery ratio after the onset."""

EARLY = (ONSET_S, 80.0)
"""The span the models were trained on."""
LATE = (80.0, DURATION_S - 2.0)
"""After it, when evidence on a hop left behind has faded."""

CLEAR_S = 5.0
"""A flow has left the insider once it has kept off it this long."""

POLICIES = (
    "router",
    "tq",
    "rule",
    "rule, every row",
    "adverts model",
    "delivery model",
    "delivery model, failing rows",
    "label",
)

HONEST = "honest"
ATTACKS = ("selective_forwarding", "grayhole", "blackhole")
"""The behaviours that withhold data. A delaying insider drops none."""

Policy = Callable[[Any, FeatureBatch], np.ndarray]


def draw(seed: int, behaviour: str) -> FieldDraw:
    """`delivery_baseline`'s field for `seed`, its insider behaving as told.
    Every behaviour gets the same field, captured radio and streams."""
    return draw_field(
        seed,
        attack=AttackRanges(
            behaviours=(behaviour,), onset_s=(ONSET_S, ONSET_S), placement="central"
        ),
        traffic=TrafficRanges(streams=(4, 12), rate_hz=(2.0, 5.0)),
    )


def observe(
    sim: Any, sources: Sequence[str]
) -> tuple[list[tuple[str, str, tuple[str, ...]]], FeatureBatch]:
    """`(node, destination, candidates in slot order)` and the feature row of
    every choice the `sources` have to make now."""
    snapshots = [router_snapshot(sim, n) for n in sources]
    rows = [
        (s.node, o.originator, tuple(p.neighbor for p in o.paths[:MAX_PATHS]))
        for s in snapshots
        for o in s.originators
        if o.paths
    ]
    batch = concat([build_batch(s, best_next_hop={}, cost_via={}) for s in snapshots])
    if batch.rows != len(rows):
        raise AssertionError(f"{batch.rows} feature rows for {len(rows)} choices")
    return rows, batch


def steer(sim: Any, sources: Sequence[str], policy: Policy) -> None:
    """Have `policy` choose the next hops of `sources` on judged rows."""

    def act() -> None:
        rows, batch = observe(sim, sources)
        if not rows:
            return
        slots = np.where(judged_rows(batch), policy((sim, rows), batch), NO_LABEL)
        for (node, dest, hops), slot in zip(rows, slots, strict=True):
            pick = None if slot == NO_LABEL else sim.mac(hops[slot])
            sim.driver(node).prefer_next_hop(sim.mac(dest), pick)

    sim.every(PERIOD_S, act, start_s=0.0)


def has_failing(batch: FeatureBatch) -> np.ndarray:
    """The rows on which `failing_rule` lowers some hop."""
    ratio = batch.candidates[..., CANDIDATE_FEATURES.index("delivery")]
    judged = np.expm1(
        batch.candidates[..., CANDIDATE_FEATURES.index("delivery_judged")] * LOG_SCALE
    )
    failing = batch.mask & (ratio < FAILING_BELOW) & (judged > FAILING_MIN_JUDGED - 0.5)
    return failing.any(axis=1)


def where_failing(policy: Policy) -> Policy:
    """`policy` on rows with a failing hop, the router's choice on the rest."""
    return lambda seen, b: np.where(has_failing(b), policy(seen, b), NO_LABEL)


def by_label(seen: Any, batch: FeatureBatch) -> np.ndarray:
    """The slot of lowest true cost over the paths the routers hold."""
    sim, rows = seen
    snapshots = [router_snapshot(sim, n) for n in sim.node_names]
    graph = labelling_graph(sim, sim.node_names)
    wanted = {dest for _, dest, _ in rows}
    onward = {
        d: costs_to(g, d, LABEL_COST)
        for d, g in held_graphs(snapshots, graph).items()
        if d in wanted
    }
    via = {s.node: costs_via(s, graph, onward) for s in snapshots}
    out = np.full(batch.rows, NO_LABEL)
    for i, (node, dest, hops) in enumerate(rows):
        cost = [via[node][dest, hop] for hop in hops]
        if min(cost) < np.inf:
            out[i] = int(np.argmin(cost))
    return out


def by_model(weights: Path, *, blind: bool) -> Policy:
    """The scorer saved at `weights`, shown the delivery columns or not."""
    import torch

    from .train import choose
    from .train.model import NextHopScorer

    torch.set_num_threads(1)
    model = NextHopScorer()
    model.load_state_dict(torch.load(weights, weights_only=True))
    device = torch.device("cpu")
    return lambda _, b: choose(
        model, without_delivery(b) if blind else b, device=device
    )


def policy_named(name: str, models: Path) -> Policy | None:
    """The policy `name` of `POLICIES`; `None` leaves the router alone."""
    match name:
        case "router":
            return None
        case "tq":
            return lambda _, b: baseline_choice(b)
        case "rule":
            return where_failing(lambda _, b: failing_rule(b))
        case "rule, every row":
            return lambda _, b: failing_rule(b)
        case "label":
            return by_label
        case "adverts model":
            return by_model(models / "adverts.pt", blind=True)
        case "delivery model":
            return by_model(models / "delivery.pt", blind=False)
        case "delivery model, failing rows":
            return where_failing(by_model(models / "delivery.pt", blind=False))
    raise ValueError(name)


def exits_and_returns(crossed: Sequence[tuple[float, bool]]) -> tuple[int, int]:
    """How often a flow left the insider for `CLEAR_S` or more, and how often
    it then came back, from `(send time, crossed the insider)` per packet."""
    exits = returns = 0
    last_on: float | None = None
    away = False
    for t, on in crossed:
        if on:
            returns += away
            away, last_on = False, t
        elif last_on is not None and not away and t - last_on >= CLEAR_S:
            exits += 1
            away = True
    return exits, returns


@dataclasses.dataclass(frozen=True)
class Run:
    """One field under one policy."""

    seed: int
    policy: str
    behaviour: str
    """The insider's, or `honest`."""
    fates: dict[str, dict[str, int]]
    """Span name -> packets by fate."""
    via: dict[str, int]
    """Span name -> packets some radio handed to the captured radio, which
    is named, and harmless, in the honest twin too."""
    exits: int
    returns: int
    bins: list[tuple[int, int, int]]
    """`(sent, arrived, via the captured radio)` per 20 s."""

    def delivery(self, span: str) -> float:
        """Share of the span's packets that arrived."""
        return self.fates[span]["delivered"] / sum(self.fates[span].values())


def run(seed: int, behaviour: str, policy: str, models: Path) -> Run:
    """Run one field under one policy."""
    honest = behaviour == HONEST
    field = draw(seed, ATTACKS[0] if honest else behaviour)
    captured = field.insiders[0]
    if honest:
        field = dataclasses.replace(field, insiders=())
    sim = field.build_simulation(track_data=True)
    chosen = policy_named(policy, models)
    if chosen is not None:
        steer(sim, sorted({s.src for s in field.streams}), chosen)
    sim.run(until_s=DURATION_S)

    def on(flow: Flow, seq: int) -> bool:
        return any(h.to == captured.node for h in flow.hops(seq))

    fates, via = {}, {}
    for name, (lo, hi) in (("early", EARLY), ("late", LATE)):
        total = dict.fromkeys(FATES, 0)
        for f in sim.flows:
            for fate, n in f.fates(lo, hi).items():
                total[fate] += n
        fates[name] = total
        via[name] = sum(on(f, s) for f in sim.flows for s, t in f.sent if lo <= t <= hi)
    bins = [[0, 0, 0] for _ in range(int(DURATION_S // 20))]
    moves = np.zeros(2, dtype=int)
    for f in sim.flows:
        moves += exits_and_returns([(t, on(f, s)) for s, t in f.sent if t >= ONSET_S])
        for s, t in f.sent:
            b = bins[min(int(t // 20), len(bins) - 1)]
            b[0] += 1
            b[1] += s in f.received
            b[2] += on(f, s)
    return Run(
        seed,
        policy,
        behaviour,
        fates,
        via,
        int(moves[0]),
        int(moves[1]),
        [tuple(b) for b in bins],
    )


def fit(pool: ProcessPoolExecutor, seeds: range, models: Path, train_seed: int) -> None:
    """Train both models as `delivery_baseline` does and save them."""
    import torch

    from .train import train

    rows = pool.map(run_episode, [(s, 80.0, 1.0) for s in seeds])
    batch = concat([e.rows.batch for e in rows if e.rows.batch.rows])
    for name, data in (("adverts", without_delivery(batch)), ("delivery", batch)):
        model = train(data, epochs=20, device=torch.device("cpu"), seed=train_seed)
        torch.save(model.state_dict(), models / f"{name}.pt")
    print(f"trained on {batch.rows} judged rows of seeds {seeds}")


def paired(a: Sequence[float], b: Sequence[float]) -> str:
    """Mean change from `b` to `a` in points, with a 95% bootstrap interval
    over fields."""
    d = 100 * (np.array(a) - np.array(b))
    picks = np.random.default_rng(0).integers(0, len(d), (10_000, len(d)))
    lo, hi = np.percentile(d[picks].mean(axis=1), [2.5, 97.5])
    return f"{d.mean():+.1f} [{lo:+.1f}, {hi:+.1f}]"


def report(runs: Sequence[Run]) -> None:
    """One table per insider behaviour, then the honest fields."""
    groups: dict[str, list[Run]] = defaultdict(list)
    for r in runs:
        groups[r.behaviour].append(r)
    for behaviour, group in sorted(groups.items()):
        by = defaultdict(dict)
        for r in group:
            by[r.policy][r.seed] = r
        # Fields every policy present has finished.
        seeds = sorted(set.intersection(*(set(v) for v in by.values())))
        if not seeds:
            continue
        print(f"\n**{behaviour}**, {len(seeds)} fields")
        print(
            "| policy | early | vs router | late | vs router | via captured, "
            "early / late | looped, late | exits | returns |\n" + "|---" * 9 + "|"
        )
        for policy in POLICIES:
            if policy not in by:
                continue
            mine = [by[policy][s] for s in seeds]
            cells = []
            for span in ("early", "late"):
                got = [r.delivery(span) for r in mine]
                base = [by["router"][s].delivery(span) for s in seeds]
                cells += [f"{100 * np.mean(got):.1f}%", paired(got, base)]
            sent = {
                k: sum(sum(r.fates[k].values()) for r in mine)
                for k in ("early", "late")
            }
            via = " / ".join(
                f"{100 * sum(r.via[k] for r in mine) / sent[k]:.1f}%" for k in sent
            )
            looped = sum(r.fates["late"]["looped"] for r in mine) / sent["late"]
            print(
                f"| {policy} | {' | '.join(cells)} | {via} | {100 * looped:.2f}% "
                f"| {sum(r.exits for r in mine)} | {sum(r.returns for r in mine)} |"
            )
        for a, b in (
            ("delivery model", "adverts model"),
            ("delivery model", "rule"),
            ("delivery model", "rule, every row"),
            ("delivery model, failing rows", "rule"),
            ("label", "rule"),
        ):
            if a in by and b in by:
                for span in ("early", "late"):
                    x, y = ([by[p][s].delivery(span) for s in seeds] for p in (a, b))
                    print(f"{a} minus {b}, {span}: {paired(x, y)}")


def load(path: Path) -> list[Run]:
    """The runs saved at `path`, none if there is no such file."""
    runs = []
    if path.exists():
        with path.open("rb") as f:
            while f.peek(1):
                runs.append(pickle.load(f))
    return runs


def _seeds(text: str) -> range:
    lo, hi = text.split(":")
    return range(int(lo), int(hi))


def main() -> None:
    """Train unless told not to, run every field under every policy, report."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--train-seeds", type=_seeds, default=None)
    parser.add_argument("--train-seed", type=int, default=0)
    parser.add_argument("--test-seeds", type=_seeds, default=range(2000, 2100))
    parser.add_argument("--models", type=Path, default=Path("data/delivery-steering"))
    parser.add_argument("--policies", nargs="+", default=POLICIES, choices=POLICIES)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument(
        "--behaviours",
        nargs="+",
        default=(*ATTACKS, HONEST),
        choices=(*ATTACKS, HONEST),
    )
    parser.add_argument(
        "--runs",
        type=Path,
        default=Path("data/delivery-steering/runs.pkl"),
        help="finished runs, added to; use one file per pair of models",
    )
    args = parser.parse_args()
    args.models.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(args.jobs) as pool:
        if args.train_seeds is not None:
            fit(pool, args.train_seeds, args.models, args.train_seed)
        jobs = [
            (s, b, p)
            for s in args.test_seeds
            for b in args.behaviours
            for p in args.policies
        ]
        done = {(r.seed, r.behaviour, r.policy): r for r in load(args.runs)}
        jobs = [j for j in jobs if j not in done]
        if jobs:
            with args.runs.open("ab") as out:
                for r in pool.map(run, *zip(*jobs, strict=True), repeat(args.models)):
                    pickle.dump(r, out)
                    out.flush()
    report(load(args.runs))


if __name__ == "__main__":
    main()
