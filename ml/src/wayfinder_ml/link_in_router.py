r"""Design 59 §4, stage 1's second test: does a learned link delivery, used
*inside* the router in place of design 41's counted echo ratio, deliver more?

Each node reads only its own evidence about its own links (`EVIDENCE`), a small
network turns it into a delivery per neighbour, and the router ranks and
advertises paths at `last_tq * p` (`PyDriver.learn_delivery`). The estimates
travel in the OGMs, a round per hop, as they would on real nodes.

    python -m wayfinder_ml.link_in_router train --models DIR
    python -m wayfinder_ml.link_in_router run --models DIR --seeds 1000:1040

Policies: `router` counts echoes (today's), `learned` uses the network,
`linear` a logistic regression on the same evidence, `quality` one on signal
quality alone, and `truth` the link's true average delivery, which bounds what
any estimate can gain here.

Design 59 §10's tables, after `train --models DIR` on the default seeds:

    # fresh fields (read once; do not choose anything on them again)
    run --models DIR --seeds 4000:4040 --policies router learned linear quality
    # selection fields
    run --models DIR --seeds 1000:1040 \
        --policies router learned linear quality truth
    # every radio reads 6 dB high, then low
    run --models DIR --seeds 1000:1040 --fields deep mobile --reads-db 6
    run --models DIR --seeds 1000:1040 --fields deep mobile --reads-db -6
    # contended Wi-Fi with retries
    run --models DIR --seeds 1000:1040 --fields wifi-deep wifi-mobile
"""

from __future__ import annotations

import argparse
import math
import pickle
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

import numpy as np
from wayfinder_sim.channel import FreeSpacePathLoss

from . import steering_baseline as sb
from .generate import labelling_graph, router_snapshot
from .link_delivery import EVIDENCE as HEARD
from .link_delivery import LinkEvidence
from .oracle import Edge

EVIDENCE = (*HEARD, "echo_root", "echo_known", "echo_sent")
"""`LinkEvidence`'s columns, then the root of the echo ratio (1 when nothing is
known, as the router ranks it), whether it is known, and how much of the
16-OGM window it is out of."""

PERIOD_S = 0.25

_QUALITY = FreeSpacePathLoss.quality


class Evidence:
    """One run's evidence, per `(node, neighbour)`."""

    def __init__(self) -> None:
        self._heard = LinkEvidence()

    def see(self, sim: Any) -> dict[Edge, np.ndarray]:
        """Read every powered-on router and return `EVIDENCE` per link."""
        names = [n for n in sim.node_names if sim.is_up(n)]
        rows = {}
        for (node, peer), row in self._heard.see(
            [router_snapshot(sim, n) for n in names]
        ).items():
            echo = sim.driver(node).echo_ratio(sim.mac(peer))
            known = echo is not None and echo[1] > 0
            extra = (
                (math.sqrt(echo[0] / echo[1]), 1.0, echo[1] / 16)
                if known
                else (1.0, 0.0, 0.0)
            )
            rows[node, peer] = np.array([*row, *extra], dtype=np.float32)
        return rows


def load(weights: Path) -> Callable[[np.ndarray], np.ndarray]:
    """The network saved at `weights`, as evidence rows to deliveries."""
    w = np.load(weights)

    if "w0" not in w:  # The seven-weight logistic regression.
        return lambda x: 1.0 / (1.0 + np.exp(-(x @ w["w"] + w["b"])))

    def net(x: np.ndarray) -> np.ndarray:
        for i in range(2):
            x = np.maximum(x @ w[f"w{i}"].T + w[f"b{i}"], 0.0)
        return 1.0 / (1.0 + np.exp(-(x @ w["w2"].T + w["b2"])[:, 0]))

    return net


def install(sim: Any, policy: str, models: Path) -> None:
    """Have `policy` set every node's link deliveries as `sim` runs."""
    if policy == "router":
        return
    evidence = Evidence()
    net = load(models / f"{policy}.npz") if policy != "truth" else None

    def act() -> None:
        if net is None:
            up = [n for n in sim.node_names if sim.is_up(n)]
            graph = labelling_graph(sim, up)
            p = {(a, b): graph.get((a, b), 0.0) for a in up for b in up if a != b}
        else:
            rows = evidence.see(sim)
            if not rows:
                return
            p = dict(
                zip(rows, net(np.stack(list(rows.values()))).tolist(), strict=True)
            )
        for (node, peer), delivery in p.items():
            sim.driver(node).learn_delivery(sim.mac(peer), delivery)

    sim.every(PERIOD_S, act)


def training(field: str, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """One field's links every 2 s: evidence and true delivery."""
    sim = sb._draw(field, seed).build_simulation()
    evidence, xs, ys = Evidence(), [], []

    def look() -> None:
        rows = evidence.see(sim)
        t = sim.env.now / 1000.0
        if t >= 4.0 and t % 2.0 == 0.0:
            graph = labelling_graph(sim, sim.node_names)
            xs.extend(rows.values())
            ys.extend(graph.get(e, 0.0) for e in rows)

    sim.every(PERIOD_S, look)
    sim.run(until_s=sb.DURATION_S)
    return (
        np.array(xs, np.float32).reshape(-1, len(EVIDENCE)),
        np.array(ys, np.float32),
    )


def fit(x: np.ndarray, y: np.ndarray, out: Path, *, epochs: int = 8) -> None:
    """Fit the network by cross-entropy against the true delivery."""
    import torch
    from torch import nn

    torch.manual_seed(0)
    net = nn.Sequential(
        nn.Linear(x.shape[1], 32),
        nn.ReLU(),
        nn.Linear(32, 32),
        nn.ReLU(),
        nn.Linear(32, 1),
    )
    opt = torch.optim.Adam(net.parameters(), lr=1e-3)
    loss = nn.BCEWithLogitsLoss()
    tx, ty = torch.from_numpy(x), torch.from_numpy(y)
    for _ in range(epochs):
        for idx in torch.randperm(len(tx)).split(1024):
            opt.zero_grad()
            loss(net(tx[idx])[:, 0], ty[idx]).backward()
            opt.step()
    layers = [m for m in net if isinstance(m, nn.Linear)]
    np.savez(
        out,
        **{f"w{i}": m.weight.detach().numpy() for i, m in enumerate(layers)},
        **{f"b{i}": m.bias.detach().numpy() for i, m in enumerate(layers)},
    )


def fit_linear(
    x: np.ndarray, y: np.ndarray, out: Path, *, columns: tuple[str, ...] = EVIDENCE
) -> None:
    """A logistic regression on `columns` of the evidence: is a network needed?"""
    import torch

    x = np.where([c in columns for c in EVIDENCE], x, np.float32(0.0))
    w = torch.zeros(x.shape[1], requires_grad=True)
    b = torch.zeros(1, requires_grad=True)
    tx, ty = torch.from_numpy(x), torch.from_numpy(y)
    opt = torch.optim.LBFGS([w, b], max_iter=200, line_search_fn="strong_wolfe")

    def step() -> torch.Tensor:
        opt.zero_grad()
        loss = torch.nn.functional.binary_cross_entropy_with_logits(tx @ w + b, ty)
        loss.backward()
        return loss

    opt.step(step)
    np.savez(out, w=w.detach().numpy(), b=b.detach().numpy())


def wifi(field: str, seed: int) -> Any:
    """`field`'s radios on contended 6 Mb/s Wi-Fi with retries (design 56)."""
    import itertools
    import random

    from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
    from wayfinder_sim.scenario import Node, Simulation
    from wayfinder_sim.topology import shared_lan

    f = sb._draw(field, seed)
    medium = Medium(FixedRate(6e6), csma=WIFI_6M)
    sim = Simulation(
        [Node(n, mobility=m) for n, m in zip(f.names, f.mobilities, strict=True)],
        shared_lan(list(f.names), f.radio, medium=medium, tx_delay_s=0),
        seed=seed,
        timing="arrival",
    )
    for a, b in random.Random(seed).sample(list(itertools.permutations(f.names, 2)), 8):
        sim.stream(a, b, rate_hz=2.0, start_s=20.0, duration_s=60.0)
    return sim


def _misread(reads_db: float) -> None:
    """Have every radio in this process report the signal `reads_db` stronger
    than it is. Only the reading moves: what a link delivers does not change,
    and the models keep what they learned from radios that read true."""
    FreeSpacePathLoss.quality = lambda self, rssi_dbm: _QUALITY(
        self, rssi_dbm + reads_db
    )


def episode(
    field: str, policy: str, seed: int, models: Path, reads_db: float = 0.0
) -> tuple[Any, ...]:
    """Delivery, looped share and sends per packet of one field."""
    _misread(reads_db)
    if field.startswith("wifi-"):
        sim = wifi(field.removeprefix("wifi-"), seed)
    else:
        sim = sb._draw(field, seed, sb.TRAFFIC).build_simulation()
    install(sim, policy, models)
    sim.run(until_s=sb.DURATION_S)
    fates: dict[str, int] = {}
    sends = 0
    end_s = sb.DURATION_S - 1.0
    for flow in sim.flows:
        for fate, n in flow.fates(None, end_s).items():
            fates[fate] = fates.get(fate, 0) + n
        sends += sum(len(flow.hops(s)) for s, t in flow.sent if t <= end_s)
    total = sum(fates.values())
    return (
        field,
        policy,
        seed,
        fates["delivered"] / total,
        fates.get("looped", 0) / total,
        sends / total,
    )


def report(rows: list[tuple[Any, ...]]) -> None:
    """Each policy against `router`, paired by field."""
    rng = np.random.default_rng(0)
    for field in dict.fromkeys(r[0] for r in rows):
        by = {(p, s): r for f, p, s, *r in rows if f == field}
        seeds = sorted({s for _, s in by})
        for policy in dict.fromkeys(r[1] for r in rows):
            v = np.array([by[policy, s] for s in seeds])
            d = 100 * (v[:, 0] - np.array([by["router", s][0] for s in seeds]))
            m = d[rng.integers(0, len(d), (10_000, len(d)))].mean(1)
            lo, hi = np.percentile(m, [2.5, 97.5])
            print(
                f"{field:8} {policy:10} {100 * v[:, 0].mean():.1f}%  {d.mean():+.1f} "
                f"[{lo:+.1f},{hi:+.1f}]  up/down {(d > 0).sum()}/{(d < 0).sum()}  "
                f"looped {100 * v[:, 1].mean():.2f}%  sends {v[:, 2].mean():.2f}",
                flush=True,
            )


def main() -> None:
    """Train, or run and report."""
    ap = argparse.ArgumentParser()
    ap.add_argument("do", choices=["train", "run"])
    ap.add_argument("--models", type=Path, required=True)
    ap.add_argument("--seeds", default="0:40")
    ap.add_argument("--fields", nargs="+", default=list(sb.FIELDS))
    ap.add_argument("--policies", nargs="+", default=["router", "learned", "truth"])
    ap.add_argument("--reads-db", type=float, default=0.0)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    seeds = range(*map(int, a.seeds.split(":")))
    a.models.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor() as pool:
        if a.do == "train":
            jobs = [(f, s) for f in sb.TRAIN_FIELDS for s in seeds]
            parts = list(pool.map(training, *zip(*jobs, strict=True)))
            x = np.concatenate([p[0] for p in parts])
            y = np.concatenate([p[1] for p in parts])
            np.savez_compressed(a.models / "rows.npz", x=x, y=y)
            fit(x, y, a.models / "learned.npz")
            fit_linear(x, y, a.models / "linear.npz")
            fit_linear(x, y, a.models / "quality.npz", columns=("quality",))
            p = load(a.models / "learned.npz")(x)
            echo = x[:, EVIDENCE.index("echo_root")]
            print(
                len(x),
                "rows; mean error",
                abs(p - y).mean(),
                "echo root",
                abs(echo - y).mean(),
            )
            return
        jobs = [
            (f, p, s, a.models, a.reads_db)
            for f in a.fields
            for p in a.policies
            for s in seeds
        ]
        rows = list(pool.map(episode, *zip(*jobs, strict=True)))
    if a.out:
        a.out.write_bytes(pickle.dumps(rows))
    report(rows)


if __name__ == "__main__":
    main()
