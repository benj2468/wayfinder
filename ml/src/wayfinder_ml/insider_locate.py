"""Which relay is dropping data? Every flow's delivery reports, pooled.

One source cannot tell a relay that withholds data from a poor link: both
read as "lost" in design 46's ledger, and an honest drawn field loses plenty.
A whole mesh's ledgers can. Every flow crossing the insider loses more than
its links explain, and flows that share those links but not the insider do
not. This is that comparison, in two parts:

1. **What a link loses honestly** (`LinkLoss`), learned: a hop's expected
   `-ln p` as a function of the link quality the routers report for it,
   fitted on honest meshes. A path's `-ln p` is the sum over its hops,
   because nothing re-sends a lost frame per hop.
2. **What each relay loses on top** (`suspects`): for every relay, how much
   better the counts are explained if it also withheld a share `d` of what it
   was handed (a log-likelihood ratio, maximised over `d`). One loss scale is
   fitted for the whole mesh under both hypotheses, since a radio's
   quality-to-delivery curve differs between fields. The best-explained relay
   is taken as given before the others are scored again, so an honest relay
   sharing flows with the insider is not blamed for the insider's losses.

**What it reads** is what an operator's tool polling every node would hold:
each node's next hops and link qualities, and for each flow how much of what
its source sent arrived. `CONDITIONS` names where that last part comes from:
either both ends are asked (`counts`), or only the source is, and it knows
what design 46's delivery reports told it (`reports`). No node
can be asked for either yet, so this runs on the simulator only.

The insider's own answers cannot be trusted. A link's quality is therefore
the better of what its two ends say, so an insider cannot excuse its losses
by calling its own links poor. It can still name a false next hop, which the
`counts, false next hop` condition measures.

    uv run python -m wayfinder_ml.insider_locate --field sharp

Needs the simulator, not torch.
"""

from __future__ import annotations

import argparse
import dataclasses
import math
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from random import Random
from typing import Any

import numpy as np

from .insider_twin import honest_twin

QUALITY_KNOTS = np.array([0, 130, 140, 150, 160, 170, 185, 205, 230, 255], float)
"""Where `LinkLoss` is piecewise linear, on the router's 0-255 link quality.
Closest together over the waterfall, where delivery changes fastest."""

DROP_SHARES = np.linspace(0.0, 0.98, 50)
"""The shares of handed-over data a relay is tested for withholding."""

LOSS_SCALES = np.exp(np.linspace(-1.5, 1.5, 13))
"""The mesh-wide multipliers of `LinkLoss` that are tried."""

LOSS_SCALE_SD = 0.5
"""Standard deviation of the log-normal prior on that multiplier."""

MIN_JUDGED = 8
"""A relay handed fewer judged packets than this is not scored."""

MAX_HOPS = 9
"""A polled route longer than this is taken to be a loop."""


@dataclasses.dataclass(frozen=True)
class Hop:
    """One hop of a polled route: `sender` hands the packet to `receiver`
    over a link of reported `quality` (0-255)."""

    sender: str
    receiver: str
    quality: float


@dataclasses.dataclass(frozen=True)
class Cell:
    """One flow's packets sent in one polling interval, and their verdicts."""

    t_s: float
    judged: int
    received: float
    """How many arrived; a fraction where only a share is known."""
    route: tuple[Hop, ...]
    """The route the polled tables gave at `t_s`, source to destination."""

    @property
    def relays(self) -> tuple[str, ...]:
        """The nodes that had to pass the packets on, in route order."""
        return tuple(h.receiver for h in self.route[:-1])


@dataclasses.dataclass(frozen=True)
class Poll:
    """What every node answered at one instant."""

    t_s: float
    next_hop: Mapping[tuple[str, str], str]
    """`(node, destination)` to the next hop `node` selects."""
    quality: Mapping[tuple[str, str], int]
    """`(node, neighbour)` to the link quality `node` reports for it."""

    def link_quality(self, a: str, b: str) -> float:
        """The better of what the two ends report, 0 when neither does: an
        end that lies its own link down is overruled by the other."""
        return max(self.quality.get((a, b), 0), self.quality.get((b, a), 0))

    def route(self, src: str, dst: str) -> tuple[Hop, ...] | None:
        """The route the tables give from `src` to `dst`, or `None` where it
        ends without a next hop, loops, or passes `MAX_HOPS`."""
        hops: list[Hop] = []
        seen = {src}
        node = src
        while node != dst:
            nxt = self.next_hop.get((node, dst))
            if nxt is None or nxt in seen or len(hops) == MAX_HOPS:
                return None
            hops.append(Hop(node, nxt, self.link_quality(node, nxt)))
            seen.add(nxt)
            node = nxt
        return tuple(hops)


def _knot_weights(quality: float) -> np.ndarray:
    """`quality`'s linear-interpolation weights over `QUALITY_KNOTS`."""
    q = min(max(quality, QUALITY_KNOTS[0]), QUALITY_KNOTS[-1])
    j = min(
        int(np.searchsorted(QUALITY_KNOTS, q, side="right")) - 1,
        len(QUALITY_KNOTS) - 2,
    )
    w = (q - QUALITY_KNOTS[j]) / (QUALITY_KNOTS[j + 1] - QUALITY_KNOTS[j])
    out = np.zeros(len(QUALITY_KNOTS))
    out[j], out[j + 1] = 1.0 - w, w
    return out


def _route_weights(cells: Sequence[Cell]) -> np.ndarray:
    return np.array(
        [sum(_knot_weights(h.quality) for h in c.route) for c in cells], float
    ).reshape(len(cells), len(QUALITY_KNOTS))


def _counts(cells: Sequence[Cell]) -> tuple[np.ndarray, np.ndarray]:
    return (
        np.array([c.judged for c in cells], float),
        np.array([c.received for c in cells], float),
    )


@dataclasses.dataclass(frozen=True)
class LinkLoss:
    """A hop's expected `-ln p` at each of `QUALITY_KNOTS`."""

    cost: np.ndarray

    def of(self, cells: Sequence[Cell]) -> np.ndarray:
        """Each cell's expected `-ln p` over its whole route."""
        return np.maximum(_route_weights(cells) @ self.cost, 1e-3)

    @classmethod
    def fit(cls, cells: Sequence[Cell], *, steps: int = 1500) -> LinkLoss:
        """The curve under which `cells`' counts are likeliest: binomial
        maximum likelihood by Adam on the log of each knot's cost, so a cost
        is always positive. `cells` must come from honest meshes: an
        insider's losses in them would be learned as the links' own."""
        if not cells:
            raise ValueError("no cells to fit a link-loss curve on")
        weights = _route_weights(cells)
        n, k = _counts(cells)
        theta = np.full(len(QUALITY_KNOTS), -2.0)
        first, second = np.zeros_like(theta), np.zeros_like(theta)
        for step in range(1, steps + 1):
            cost = np.exp(theta)
            c = np.maximum(weights @ cost, 1e-4)
            q = np.exp(-c)
            slope = ((n - k) * q / (1.0 - q) - k) / n.sum()
            # The weak pull to exp(-2) only decides knots no cell touches.
            grad = (weights.T @ slope) * cost - 1e-4 * (theta + 2.0)
            first = 0.9 * first + 0.1 * grad
            second = 0.99 * second + 0.01 * grad**2
            theta = theta + 0.05 * (first / (1 - 0.9**step)) / (
                np.sqrt(second / (1 - 0.99**step)) + 1e-9
            )
        return cls(np.exp(theta))


@dataclasses.dataclass(frozen=True)
class Suspect:
    """One relay's evidence of withholding data."""

    node: str
    score: float
    """Log-likelihood ratio of "it withholds `drop_share`" over "it is
    honest", at least 0. Comparable between relays and meshes."""
    drop_share: float
    """The likeliest share of handed-over data it withholds."""
    judged: int
    """Judged packets routed through it."""


def suspects(
    cells: Sequence[Cell], loss: LinkLoss, *, rounds: int = 3
) -> list[Suspect]:
    """Every relay with `MIN_JUDGED` packets through it, most suspect first.

    Works in rounds. Each round scores the remaining relays given the drop
    shares already attributed, and attributes the top one; after `rounds` the
    rest keep that round's score. A relay's score therefore only counts loss
    that the relays ranked above it do not explain."""
    if not cells:
        return []
    n, k = _counts(cells)
    scaled = LOSS_SCALES[:, None] * loss.of(cells)[None, :]
    prior = -(np.log(LOSS_SCALES) ** 2) / (2 * LOSS_SCALE_SD**2)
    through = {
        v: mask
        for v in sorted({r for c in cells for r in c.relays})
        if n[mask := np.array([v in c.relays for c in cells])].sum() >= MIN_JUDGED
    }

    def likelihood(cost: np.ndarray, m: np.ndarray) -> np.ndarray:
        q = np.clip(np.exp(-cost), 1e-6, 1 - 1e-6)
        return k[m] * np.log(q) + (n[m] - k[m]) * np.log(1 - q)

    everything = np.ones(len(cells), bool)
    extra = np.zeros(len(cells))
    ranked: list[Suspect] = []
    for round_ in range(rounds):
        base = likelihood(scaled + extra, everything)
        honest = float((base.sum(1) + prior).max())
        found = []
        for v, m in through.items():
            if any(s.node == v for s in ranked):
                continue
            with_drop = np.stack(
                [
                    likelihood((scaled + extra)[:, m] - math.log1p(-d), m).sum(1)
                    for d in DROP_SHARES
                ],
                axis=1,
            )
            total = base[:, ~m].sum(1)[:, None] + with_drop + prior[:, None]
            best = np.unravel_index(int(total.argmax()), total.shape)
            found.append(
                Suspect(
                    v,
                    max(float(total[best]) - honest, 0.0),
                    float(DROP_SHARES[best[1]]),
                    int(n[m].sum()),
                )
            )
        found.sort(key=lambda s: (-s.score, s.node))
        if round_ == rounds - 1 or not found:
            ranked += found
            break
        ranked.append(found[0])
        extra = extra - np.where(
            through[found[0].node], math.log1p(-found[0].drop_share), 0.0
        )
    return ranked


def raw_loss(cells: Sequence[Cell]) -> list[Suspect]:
    """The comparison without a model: relays by the share of judged packets
    lost on routes through them, `score` being that share."""
    n: dict[str, int] = defaultdict(int)
    k: dict[str, float] = defaultdict(float)
    for c in cells:
        for v in c.relays:
            n[v] += c.judged
            k[v] += c.received
    out = [
        Suspect(v, 1 - k[v] / n[v], 1 - k[v] / n[v], n[v])
        for v in n
        if n[v] >= MIN_JUDGED
    ]
    return sorted(out, key=lambda s: (-s.score, s.node))


@dataclasses.dataclass(frozen=True)
class Episode:
    """One mesh's run, reduced to what the operator's tool would see plus the
    truth it is scored against."""

    seed: int
    insider: str | None
    behaviour: str
    """The insider's behaviour, or `"honest"`."""
    withheld: int
    """Stream packets the insider was handed and dropped in the window."""
    cells: Mapping[str, tuple[Cell, ...]]
    """The evidence under each of `CONDITIONS`."""


CONDITIONS = {
    "counts": "both ends of a flow are asked what they sent and received",
    "reports": "the source's design 46 ledger, whose reports can be lost",
    "reports, corrected": "that ledger, if a late report may correct a timeout",
    "reports, running count": "and each report also carries a total received",
    "counts, false next hop": "the insider blames a neighbour (`frame_neighbour`)",
    "counts, 5 s polls": "tables five seconds stale at worst, not one",
}
"""What the evidence is, by name. Each is the same run seen differently."""

ONSET_S = 40.0
"""When the insider turns."""
STREAM_START_S = 10.0
"""When every stream starts, once most fields' routes have settled."""


def dropping(t_s: float, on_off_s: float | None) -> bool:
    """Whether the insider misbehaves at `t_s`: always from `ONSET_S`, or with
    `on_off_s`, for that long and then honestly for as long, in turn."""
    if on_off_s is not None and not on_off_s > 0.0:
        raise ValueError(f"on_off_s={on_off_s} is not a period > 0")
    if t_s < ONSET_S:
        return False
    return on_off_s is None or int((t_s - ONSET_S) // on_off_s) % 2 == 0


def cells_of(
    verdicts: Iterable[tuple[Any, Iterable[tuple[float, float]]]],
    polls: Sequence[Poll],
    *,
    from_s: float,
    to_s: float,
) -> tuple[Cell, ...]:
    """Each flow's `(send time, received)` verdicts for packets sent in
    `[from_s, to_s)`, grouped by the latest poll at or before the send.
    Packets with no polled route are left out: no relay can be asked about
    them."""
    times = np.array([p.t_s for p in polls])
    out = []
    for flow, judged in verdicts:
        tally: dict[int, list[float]] = defaultdict(lambda: [0, 0])
        for t, received in judged:
            i = int(np.searchsorted(times, t, side="right")) - 1
            if i >= 0 and from_s <= t < to_s:
                tally[i][0] += 1
                tally[i][1] += received
        for i, (n, k) in sorted(tally.items()):
            route = polls[i].route(flow.src, flow.dest)
            if route is not None:
                out.append(Cell(polls[i].t_s, int(n), k, route))
    return tuple(out)


def corrected_verdicts(
    flow: Any,
    arrived: Sequence[tuple[float, int, frozenset[int]]],
    *,
    running: bool,
) -> list[tuple[float, float]]:
    """`(send time, received)` for every tracked packet of `flow`, given the
    delivery reports that `arrived` (`delivery.report_times`' triples).

    Design 46 judges a packet once, so one that timed out stays lost however
    late a report shows it arrived. Here any report that covers a packet
    settles it. With `running`, a report also carries how many packets the
    destination has counted in all. That settles the packets no bitmap
    reaches, between two reports more than 64 packets apart: each is credited
    the share of them that arrived. A packet past the last report's highest
    is lost, because nothing tells its source otherwise."""
    credit: dict[int, float] = {}
    counted = 0
    previous = -1
    tracked = [(seq, t) for seq, t in flow.sent if flow.hops(seq)]
    for t_s, highest, covered in arrived:
        credit.update(dict.fromkeys(covered, 1.0))
        if not running or highest <= previous:
            continue
        total = sum(at <= t_s and seq <= highest for seq, at in flow.received.items())
        gap = [q for q, _ in tracked if previous < q < highest - 63]
        if gap:
            inside = sum(previous < q for q in covered)
            share = min(max((total - counted - inside) / len(gap), 0.0), 1.0)
            for q in gap:
                credit[q] = max(credit.get(q, 0.0), share)
        counted, previous = total, highest
    return [(t, credit.get(seq, 0.0)) for seq, t in tracked]


def frame_neighbour(polls: Sequence[Poll], insider: str) -> list[Poll]:
    """`polls` with the insider lying: it names one honest neighbour, the one
    it most often really uses, as its next hop towards everything but that
    neighbour, so that neighbour appears on every route through it."""
    used: dict[str, int] = defaultdict(int)
    for p in polls:
        for (node, _), nxt in p.next_hop.items():
            used[nxt] += node == insider
    if not any(used.values()):
        return list(polls)
    victim = max(sorted(used), key=lambda v: used[v])
    return [
        dataclasses.replace(
            p,
            next_hop={
                key: victim if key[0] == insider and key[1] != victim else nxt
                for key, nxt in p.next_hop.items()
            },
        )
        for p in polls
    ]


def _poll(sim: Any, names: Mapping[bytes, str], ends: Collection[str]) -> Poll:
    next_hop: dict[tuple[str, str], str] = {}
    quality: dict[tuple[str, str], int] = {}
    for node in sim.node_names:
        driver = sim.driver(node)
        for link in driver.link_quality_records():
            quality[node, names[bytes(link.neighbor.bytes)]] = link.ewma_quality
        for record in driver.originator_table():
            dest = names[bytes(record.originator.bytes)]
            if dest in ends and record.best_next_hop is not None:
                next_hop[node, dest] = names[bytes(record.best_next_hop.bytes)]
    return Poll(sim.env.now / 1000.0, next_hop, quality)


def run_episode(
    seed: int,
    *,
    ranges: Any,
    fading: Any = None,
    attacked: bool,
    behaviours: tuple[str, ...] = ("selective_forwarding", "grayhole"),
    window_s: float = 60.0,
    on_off_s: float | None = None,
) -> Episode:
    """Draw `seed`'s field (faded, if given `FadingRanges`) with one insider on its busiest relay, add three to
    eight background streams between honest radios, run it (or its honest
    twin) polling every node each second, and reduce the `window_s` after the
    onset to cells under each of `CONDITIONS`.

    A delivery report travels back over the route the tables give at that
    instant: it is lost at each hop with the channel's own probability, and
    always at an insider, which drops reports like data.

    With `on_off_s`, the insider misbehaves only in alternate periods of that
    length from the onset (`dropping`), reports included, and is honest in
    between."""
    from wayfinder_sim import delivery
    from wayfinder_sim.insider import Insider
    from wayfinder_sim.randomise import AttackRanges, TrafficRanges, draw_field

    from .generate import _advance

    drawn = draw_field(
        seed,
        ranges,
        attack=AttackRanges(
            onset_s=(ONSET_S, ONSET_S), placement="central", behaviours=behaviours
        ),
        traffic=TrafficRanges(start_s=(STREAM_START_S, STREAM_START_S)),
        fading=fading,
    )
    (insider,) = drawn.insiders
    sim = (drawn if attacked else honest_twin(drawn)).build_simulation()
    # Past the window, so its last packets are judged by report, not cut off.
    end_s = ONSET_S + window_s + 15.0
    if attacked and on_off_s is not None:
        # The latest `misbehave` wins, so each call switches the firmware.
        honest_firmware = Insider(frozenset())
        for k, at_s in enumerate(np.arange(ONSET_S + on_off_s, end_s, on_off_s)):
            firmware = insider.insider if k % 2 else honest_firmware
            sim.misbehave(insider.node, firmware, at_s=float(at_s))
    rng = Random(f"{seed}:background")
    honest = [n for n in drawn.names if n != insider.node]
    for _ in range(rng.randint(3, 8)):
        src, dst = rng.sample(honest, 2)
        sim.stream(
            src,
            dst,
            rate_hz=rng.uniform(1.0, 5.0),
            start_s=STREAM_START_S,
            duration_s=3600.0,
        )
    names = {bytes(sim.mac(n).bytes): n for n in sim.node_names}
    ends = {f.src for f in sim.flows} | {f.dest for f in sim.flows}
    polls = []
    for t in np.arange(STREAM_START_S, end_s + 1e-9, 1.0):
        _advance(sim, float(t))
        polls.append(_poll(sim, names, ends))

    times = [p.t_s for p in polls]
    dice = Random(f"{seed}:reports")

    def report_arrives(flow: Any, t_s: float) -> bool:
        i = max(int(np.searchsorted(times, t_s, side="right")) - 1, 0)
        route = polls[i].route(flow.dest, flow.src)
        if route is None:
            return False
        turned = attacked and dropping(t_s, on_off_s)
        if turned and any(h.receiver == insider.node for h in route[:-1]):
            return False
        return all(
            dice.random() < drawn.average_delivery(h.sender, h.receiver, t_s)
            for h in route
        )

    counts = [
        (f, [(t, seq in f.received) for seq, t in f.sent if f.hops(seq)])
        for f in sim.flows
    ]
    reports, corrected, totalled = [], [], []
    for f in sim.flows:
        sent = dict(f.sent)
        arrived = [r for r in delivery.report_times(f) if report_arrives(f, r[0])]
        got = {t for t, _, _ in arrived}
        ledger = delivery.judge(f, report_arrives=got.__contains__)
        reports.append((f, [(sent[v.seq], v.received) for v in ledger.verdicts]))
        corrected.append((f, corrected_verdicts(f, arrived, running=False)))
        totalled.append((f, corrected_verdicts(f, arrived, running=True)))
    framed = frame_neighbour(polls, insider.node) if attacked else polls
    window = partial(cells_of, from_s=ONSET_S, to_s=ONSET_S + window_s)
    withheld = 0
    if attacked:
        for flow in sim.flows:
            for seq, t in flow.sent:
                last = flow.last_hop(seq)
                withheld += (
                    ONSET_S <= t < ONSET_S + window_s
                    and last is not None
                    and last.to == insider.node
                    and flow.fate(seq) == "dropped_at_relay"
                )
    return Episode(
        seed=seed,
        insider=insider.node if attacked else None,
        behaviour=insider.behaviour if attacked else "honest",
        withheld=withheld,
        cells=dict(
            zip(
                CONDITIONS,
                (
                    window(counts, polls),
                    window(reports, polls),
                    window(corrected, polls),
                    window(totalled, polls),
                    window(counts, framed),
                    window(counts, polls[::5]),
                ),
                strict=True,
            )
        ),
    )


@dataclasses.dataclass(frozen=True)
class Result:
    """How one ranking did on a group of attacked meshes."""

    meshes: int
    ranked_first: float
    """Share whose top suspect is the insider."""
    caught: float
    """Share whose insider scored over the alarm threshold."""
    wrongly_blamed: float
    """Share with an honest relay over the threshold."""


def alarm_threshold(top_scores: Sequence[float], false_alarms: float) -> float:
    """The score that at most `false_alarms` of these honest meshes' top
    scores exceed."""
    if not top_scores:
        raise ValueError("no honest meshes to set a threshold on")
    ordered = sorted(top_scores, reverse=True)
    return ordered[min(math.floor(false_alarms * len(ordered)), len(ordered) - 1)]


def evaluate(
    episodes: Sequence[Episode],
    rankings: Sequence[Sequence[Suspect]],
    threshold: float,
) -> Result:
    """Score `rankings`, one per attacked episode, against the truth."""
    first = caught = blamed = 0
    for episode, ranking in zip(episodes, rankings, strict=True):
        over = {s.node for s in ranking if s.score > threshold}
        first += bool(ranking) and ranking[0].node == episode.insider
        caught += episode.insider in over
        blamed += bool(over - {episode.insider})
    n = len(episodes)
    if n == 0:
        return Result(0, math.nan, math.nan, math.nan)
    return Result(n, first / n, caught / n, blamed / n)


def _ranges(field: str) -> Any:
    from wayfinder_sim.randomise import FieldRanges

    return {
        "default": FieldRanges(),
        # `reroute_sweep.RANGES`: a weaker radio over a larger square, so
        # flows need relays, and a waterfall a dB or two wide.
        "sharp": FieldRanges(
            tx_power_dbm=(14.0, 18.0),
            side_m=(800.0, 1500.0),
            delivery_steepness=(1.0, 1.0),
        ),
    }[field]


def _seeds(text: str) -> range:
    lo, hi = text.split(":")
    return range(int(lo), int(hi))


def main(argv: list[str] | None = None) -> int:
    """Fit on honest meshes, set the threshold on others, and report on
    attacked and honest meshes neither has seen."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--field", choices=("default", "sharp"), default="sharp")
    parser.add_argument(
        "--fading",
        action="store_true",
        help="draw shadowing and multipath that last (`FadingRanges`)",
    )
    parser.add_argument("--fit-seeds", type=_seeds, default=range(300, 340))
    parser.add_argument("--calibrate-seeds", type=_seeds, default=range(340, 440))
    parser.add_argument("--test-seeds", type=_seeds, default=range(440, 540))
    parser.add_argument("--window", type=float, default=60.0)
    parser.add_argument("--false-alarms", type=float, default=0.05)
    parser.add_argument("--min-withheld", type=int, default=20)
    parser.add_argument("--jobs", type=int, default=None)
    parser.add_argument(
        "--on-off",
        type=float,
        action="append",
        default=[],
        metavar="SECONDS",
        help="also test the insider dropping for SECONDS, then not, in turn; repeatable",
    )
    args = parser.parse_args(argv)

    from wayfinder_sim.randomise import FadingRanges

    ranges = _ranges(args.field)
    if args.fading:
        # The wider default stood in for fading; both would count it twice.
        ranges = dataclasses.replace(ranges, noise_sigma_db=(0.5, 1.5))
    run = partial(
        run_episode,
        ranges=ranges,
        fading=FadingRanges() if args.fading else None,
        window_s=args.window,
    )
    with ProcessPoolExecutor(args.jobs) as pool:
        honest = partial(run, attacked=False)
        fit = list(pool.map(honest, args.fit_seeds))
        calibrate = list(pool.map(honest, args.calibrate_seeds))
        clean = list(pool.map(honest, args.test_seeds))
        attacked = list(pool.map(partial(run, attacked=True), args.test_seeds))
        cycled = {
            p: list(pool.map(partial(run, attacked=True, on_off_s=p), args.test_seeds))
            for p in args.on_off
        }

    print(
        f"{args.field} fields{', faded' if args.fading else ''}: fitted on {len(fit)} honest meshes, threshold from "
        f"{len(calibrate)} more at {args.false_alarms:.0%} false alarms, tested on "
        f"{len(attacked)} attacked meshes and their {len(clean)} honest twins; "
        f"{args.window:g} s of evidence"
    )
    enough = [e for e in attacked if e.withheld >= args.min_withheld]
    groups = {
        f"{b}, ≥ {args.min_withheld} withheld": [e for e in enough if e.behaviour == b]
        for b in ("selective_forwarding", "grayhole")
    }
    groups["fewer withheld"] = [e for e in attacked if e.withheld < args.min_withheld]
    for p, episodes in cycled.items():
        for b in ("selective_forwarding", "grayhole"):
            groups[f"{b}, {p:g} s on / {p:g} s off, ≥ {args.min_withheld} withheld"] = [
                e
                for e in episodes
                if e.withheld >= args.min_withheld and e.behaviour == b
            ]
        # the floor drops more insiders the more they pause; report them, not lose them
        groups[f"{p:g} s on / {p:g} s off, fewer withheld"] = [
            e for e in episodes if e.withheld < args.min_withheld
        ]
    for condition, meaning in CONDITIONS.items():
        loss = LinkLoss.fit([c for e in fit for c in e.cells[condition]])
        curve = ", ".join(
            f"{q:.0f}: {1 - math.exp(-c):.0%}" for q, c in zip(QUALITY_KNOTS, loss.cost)
        )
        print(f"\n**{condition}** ({meaning})\n\nloss per hop by quality: {curve}\n")
        print("| ranking | insider | meshes | ranked first | caught | honest blamed |")
        print("|---|---|---|---|---|---|")
        for name, rank in {
            "model": partial(suspects, loss=loss),
            "raw loss": raw_loss,
        }.items():
            ranked = [rank(e.cells[condition]) for e in calibrate]
            tops = [r[0].score if r else 0.0 for r in ranked]
            threshold = alarm_threshold(tops, args.false_alarms)
            for label, group in {**groups, "none": clean}.items():
                r = evaluate(
                    group, [rank(e.cells[condition]) for e in group], threshold
                )
                told = (
                    ("–", "–")
                    if group is clean
                    else (f"{r.ranked_first:.0%}", f"{r.caught:.0%}")
                )
                print(
                    f"| {name} | {label} | {r.meshes} | {told[0]} | {told[1]} | "
                    f"{r.wrongly_blamed:.0%} |"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
