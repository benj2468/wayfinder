"""Compromised-count sweep: how much traffic between honest radios is lost as
more of a field's radios are captured, and how much it matters where they are.

Roadmap 1.5's first sweep. Each seed draws a whole field (`random_field.py`,
`randomise.draw_field`), and the same field is attacked with 0 to 4 captured
radios, each a **selective forwarder** from `ONSET_S`: it keeps relaying the
routing adverts and drops every data frame, so its TQ stays good and BATMAN
goes on routing into it (`selective_forwarding.py`). The insiders are placed
two ways (`AttackRanges.placement`):

- `uniform`: drawn at random, as a careless or lucky capture would be. Often
  a leaf that carries nobody's traffic.
- `central`: the radios with the highest start-time `relay_load`, as an
  attacker with a map would choose.

**What is measured.** `FLOWS` streams between honest radios, at `RATE_HZ`
each, from `STREAM_START_S`. The pairs come from one seed-fixed shuffle of
every ordered pair, skipping any with a captured end, so the more radios are
captured the fewer pairs an episode shares with the seed's honest run (about
half at three or four). An episode's delivery is the mean, over its flows,
of the share of packets sent in `[MEASURE_FROM_S, MEASURE_TO_S]` that
arrived. The loss a capture causes is taken **per episode**, against the same
field streaming *the same pairs* with nobody captured (a second, honest run
of those flows), because a field's honest delivery varies far more between
seeds and pairs than the attack does (wandering radios drive out of range; a
link in the grey zone loses frames whoever relays them).

**Converged state.** Every episode runs to `ONSET_S` first and checks that
each chosen flow's source has a route to its destination (`has_route`), and
only then runs on to `END_S`. A flow unrouted at the onset raises
`RuntimeError`, as a stream that sent nothing does: either would make
non-convergence read as loss, so the sweep refuses to report it.

**Conditions.** The default `FieldRanges`: 6 to 24 radios over a 0.4 to
1.5 km square, up to half of them moving, on one uncontended 2.4 GHz segment.
Those fields are shallow (most radio pairs are direct links), which bounds
how much any relay can matter; the result is a statement about such fields.
Seeds `SEEDS` unless narrowed.

**What it finds.** Seeds 0-19 on each of four draws of the OGM schedule
(`--mac-offset` 0, 1000, 5000, 9000). Capturing the busiest relays costs more
than capturing at random, on every draw and at every count: 18-19 points of
delivery against 10-11 for one radio, 50 against 35-36 for four.

The loss follows `Episode.crossing`, the traffic that already ran through
those radios before they were captured: 58-60% of packets for the four busiest.
Had the same four fallen silent (`Episode.silent_delivery`), the mesh would
have routed around them and delivered 78-79% instead of 35%. So most of
the loss is traffic with another way to go. That is a ceiling for a router
that avoids droppers: it charges nothing for finding out which they are.

Run: `uv run --group sim python sim/scenarios/compromised_sweep.py
[--seeds N] [--quick] [--mac-offset N] [--jobs N] [--export DIR]`
"""

from __future__ import annotations

import functools
import statistics
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from random import Random

import wayfinder_py as wf
from wayfinder_sim.randomise import PLACEMENTS, AttackRanges, draw_field
from wayfinder_sim.scenario import MacSeed
from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.traffic import Flow

COUNTS = (0, 1, 2, 3, 4)
"""How many radios are captured. Four leaves the smallest default field (six
radios) two honest ones to stream between."""

BEHAVIOUR = "selective_forwarding"
"""Every insider's behaviour: the one the routing metric cannot see. A
blackhole is routed around (`selective_forwarding.py`), so sweeping it would
measure reroute time rather than capture."""

SILENT = "blackhole"
"""The insider the mesh does route around, for `Episode.silent_delivery`."""

ONSET_S = 20.0
"""When the insiders turn. Each episode checks every chosen flow has a route
here (`require_routes`) before running on."""

STREAM_START_S = 10.0
END_S = 90.0
MEASURE_FROM_S = ONSET_S + 5.0
"""A few seconds after the onset, so packets already past the insider when it
turned are not counted either way."""
MEASURE_TO_S = END_S - 1.0
"""A second short of the end: the last packets are still in flight."""

FLOWS = 8
"""Streams per episode. Eight of a field's ordered pairs keeps a 24-radio
episode to a few seconds while sampling past any one pair's geometry."""

RATE_HZ = 2.0
SEEDS = tuple(range(20))


@dataclass(frozen=True)
class Episode:
    """One field, attacked with `insiders` radios placed by `placement`."""

    seed: int
    insiders: int
    placement: str
    node_count: int
    captured: tuple[str, ...]
    flows: tuple[tuple[str, str], ...]
    """The (source, destination) pairs streamed between, all honest."""
    delivery: float
    """Mean over `flows` of the share delivered in the measured window."""
    honest_delivery: float
    """`delivery` for the same field and `flows` with nobody captured: the
    baseline this episode's loss is taken against. Equal to `delivery` when
    `insiders` is zero."""
    drops: int
    """Frames the insiders withheld, summed: zero would mean the attack never
    touched the traffic."""
    crossing: float
    """Share of the same `flows`' packets that were sent to a radio in
    `captured` on the honest run: the traffic already exposed to the capture
    before it drops anything. Zero when `insiders` is zero."""
    silent_delivery: float
    """`delivery` had the captured radios fallen silent at the onset instead,
    which the mesh routes around: what avoiding them would be worth. Equal to
    `delivery` when `insiders` is zero."""

    @property
    def loss(self) -> float:
        """Share of delivery the capture cost these flows."""
        return self.honest_delivery - self.delivery


def require_routes(
    has_route: Callable[[str, str], bool],
    flows: Sequence[tuple[str, str]],
    seed: int,
) -> None:
    """Raise `RuntimeError` naming every flow whose source has no route to its
    destination: an unconverged flow's silence must not be reported as loss."""
    unrouted = [f for f in flows if not has_route(*f)]
    if unrouted:
        raise RuntimeError(
            f"seed {seed}: no route at onset ({ONSET_S} s) for {unrouted}"
        )


@dataclass(frozen=True)
class _Run:
    """One simulation of a field, before anything is compared."""

    node_count: int
    captured: tuple[str, ...]
    flows: tuple[tuple[str, str], ...]
    streams: list[Flow]
    delivery: float
    drops: int


def _run_field(
    seed: int,
    insiders: int,
    placement: str,
    behaviour: str,
    flows: Sequence[tuple[str, str]] | None,
    mac_seed: MacSeed,
) -> _Run:
    """Draw `seed`'s field, turn `insiders` radios to `behaviour` at the onset
    and stream over `flows`, or over the seed's shuffled pairs."""
    attack = AttackRanges(
        insiders=(insiders, insiders),
        behaviours=(behaviour,),
        onset_s=(ONSET_S, ONSET_S),
        placement=placement,
    )
    field = draw_field(seed, attack=attack)
    sim = field.build_simulation(mac_seed=mac_seed)
    captured = tuple(i.node for i in field.insiders)

    if flows is None:
        pairs = [(a, b) for a in field.names for b in field.names if a != b]
        Random(f"{seed}/flows").shuffle(pairs)
        chosen = [p for p in pairs if not set(p) & set(captured)][:FLOWS]
    else:
        chosen = list(flows)
        bad = [p for p in chosen if set(p) & set(captured)]
        if bad:
            raise ValueError(f"seed {seed}: flows {bad} have a captured end")
    streams = [
        sim.stream(
            a,
            b,
            rate_hz=RATE_HZ,
            start_s=STREAM_START_S,
            duration_s=END_S - STREAM_START_S,
        )
        for a, b in chosen
    ]
    sim.run(until_s=ONSET_S, sample_interval_ms=1000)
    require_routes(sim.has_route, chosen, seed)
    sim.run(until_s=END_S, sample_interval_ms=1000)

    ratios = [s.delivery_ratio(MEASURE_FROM_S, MEASURE_TO_S) for s in streams]
    if None in ratios:
        raise RuntimeError(f"seed {seed}: a stream sent nothing in the window")
    return _Run(
        node_count=field.node_count,
        captured=captured,
        flows=tuple(chosen),
        streams=streams,
        delivery=statistics.fmean(r for r in ratios if r is not None),
        drops=sum(sim.insider_drops(n) for n in captured),
    )


def crossing_share(streams: Sequence[Flow], radios: Sequence[str]) -> float:
    """Share of the packets `streams` sent in the measured window that some
    radio sent on to one of `radios`."""
    return statistics.fmean(
        any(hop.to in radios for hop in stream.hops(seq))
        for stream in streams
        for seq, t_s in stream.sent
        if MEASURE_FROM_S <= t_s <= MEASURE_TO_S
    )


def run_episode(
    seed: int,
    insiders: int,
    placement: str,
    flows: Sequence[tuple[str, str]] | None = None,
    *,
    mac_seed: MacSeed = None,
) -> Episode:
    """Draw `seed`'s field, capture `insiders` radios by `placement`, stream
    between honest radios and measure what arrives.

    `flows` overrides the seed's shuffled pairs and must avoid every captured
    radio (`ValueError` otherwise). With insiders, the same flows are also run
    on the same OGM schedule twice more: with nobody captured, for
    `honest_delivery` and `crossing`, and with the insiders silent, for
    `silent_delivery`. `mac_seed` draws that schedule
    (`FieldDraw.build_simulation`)."""
    run = _run_field(seed, insiders, placement, BEHAVIOUR, flows, mac_seed)
    honest = silent = run
    if insiders:
        honest = _run_field(seed, 0, placement, BEHAVIOUR, run.flows, mac_seed)
        silent = _run_field(seed, insiders, placement, SILENT, run.flows, mac_seed)
    return Episode(
        seed=seed,
        insiders=insiders,
        placement=placement,
        node_count=run.node_count,
        captured=run.captured,
        flows=run.flows,
        delivery=run.delivery,
        honest_delivery=honest.delivery,
        drops=run.drops,
        crossing=crossing_share(honest.streams, run.captured),
        silent_delivery=silent.delivery,
    )


Sweep = Mapping[tuple[str, int], Sequence[Episode]]
"""Episodes keyed by (placement, insider count), each in seed order. Both
placements' count-0 entries are the same honest runs; each attacked episode
carries its own same-flows honest baseline."""


def _run_cell(cell: tuple[str, int, int], mac_offset: int) -> list[Episode]:
    placement, insiders, seed = cell
    return [run_episode(seed, insiders, placement, mac_seed=seed + mac_offset)]


def run_sweep(
    seeds: Sequence[int] = SEEDS,
    counts: Sequence[int] = COUNTS,
    *,
    mac_offset: int = 0,
    jobs: int = 1,
) -> Sweep:
    """Every count and placement over every seed, each seed on an OGM schedule
    of its own (`mac_seed = seed + mac_offset`). The honest field is run once
    per seed and shared by both placements."""
    cells = [
        (placement, k)
        for placement in PLACEMENTS
        for k in counts
        if k > 0 or placement == PLACEMENTS[0]
    ]
    episodes, _ = run_over(
        functools.partial(_run_cell, mac_offset=mac_offset),
        [(placement, k, seed) for placement, k in cells for seed in seeds],
        jobs=jobs,
    )
    each = iter(episodes)
    ran = {cell: [next(each) for _ in seeds] for cell in cells}
    return {
        (placement, k): ran[placement if k > 0 else PLACEMENTS[0], k]
        for placement in PLACEMENTS
        for k in counts
    }


@dataclass(frozen=True)
class Row:
    """One (placement, count) cell of the sweep, over its seeds."""

    placement: str
    insiders: int
    mean_delivery: float
    median_delivery: float
    mean_loss: float
    """Mean over seeds of each episode's `loss`: its own flows' honest
    delivery minus its delivery."""
    worst_loss: float
    """The largest such loss on any one seed."""
    mean_crossing: float
    """Mean over seeds of each episode's `crossing`."""
    mean_silent_delivery: float
    """Mean over seeds of each episode's `silent_delivery`."""


def summarise(sweep: Sweep) -> list[Row]:
    """One `Row` per sweep entry, in placement then count order, each
    episode's loss taken against the honest run of its own flows."""
    rows = []
    for (placement, k), episodes in sorted(
        sweep.items(), key=lambda kv: (PLACEMENTS.index(kv[0][0]), kv[0][1])
    ):
        losses = [e.loss for e in episodes]
        deliveries = [e.delivery for e in episodes]
        rows.append(
            Row(
                placement=placement,
                insiders=k,
                mean_delivery=statistics.fmean(deliveries),
                median_delivery=statistics.median(deliveries),
                mean_loss=statistics.fmean(losses),
                worst_loss=max(losses),
                mean_crossing=statistics.fmean(e.crossing for e in episodes),
                mean_silent_delivery=statistics.fmean(
                    e.silent_delivery for e in episodes
                ),
            )
        )
    return rows


TABLE_HEADER = [
    "placement",
    "captured",
    "delivered (mean)",
    "delivered (median)",
    "lost vs honest (mean)",
    "lost vs honest (worst seed)",
    "crossed them before (mean)",
    "delivered if silent (mean)",
]


def table(rows: Sequence[Row]) -> list[list[object]]:
    """The printed and exported table, one line per `Row`."""
    return [
        [
            r.placement,
            r.insiders,
            round(r.mean_delivery, 3),
            round(r.median_delivery, 3),
            round(r.mean_loss, 3),
            round(r.worst_loss, 3),
            round(r.mean_crossing, 3),
            round(r.mean_silent_delivery, 3),
        ]
        for r in rows
    ]


def showcase(sweep: Sweep) -> Showcase:
    """The results-page entry: mean delivery against the number captured,
    one line per placement."""
    rows = summarise(sweep)
    by = {(r.placement, r.insiders): r for r in rows}
    counts = sorted({r.insiders for r in rows})
    seeds = len(sweep[PLACEMENTS[0], counts[0]])
    one = counts[1] if len(counts) > 1 else counts[0]
    top = counts[-1]
    return Showcase(
        slug="compromised-sweep",
        title="Delivery as more radios are captured",
        category="security",
        scenario="sim/scenarios/compromised_sweep.py",
        question=(
            "How much traffic does the mesh lose as more of its radios are "
            "captured, and does it matter which ones?"
        ),
        headlines=[
            Headline(
                f"{by['central', one].mean_loss * 100:.0f} points",
                f"of delivery lost to {one} captured busiest relay"
                + ("s" if one != 1 else ""),
                f"against {by['uniform', one].mean_loss * 100:.0f} when captured at "
                f"random; mean over {seeds} fields",
            ),
            Headline(
                f"{by['central', top].mean_delivery:.0%}",
                f"delivered with the {top} busiest relays captured",
                f"{by['uniform', top].mean_delivery:.0%} with {top} random ones; "
                f"{by['central', counts[0]].mean_delivery:.0%} with none",
            ),
            Headline(
                f"{max(by['central', k].worst_loss for k in counts) * 100:.0f} points",
                "of delivery the worst-hit field lost",
                "a field whose traffic funnels through a few relays",
            ),
        ],
        summary=(
            "A captured radio that keeps advertising routes but drops the data it "
            "relays is never routed around. One that falls silent is: with the "
            f"{top} busiest relays silent instead, the mesh would deliver "
            f"{by['central', top].mean_silent_delivery:.0%}."
        ),
        method=(
            "Every node runs the real wayfinder router. Each seed draws a whole "
            "field: 6 to 24 radios over a 0.4 to 1.5 km square, up to half of "
            "them moving, on one shared 2.4 GHz channel without airtime or "
            f"collisions. From {ONSET_S:.0f} s the captured radios relay routing "
            "adverts and drop all data. 'Central' captures the radios on the most "
            "start-time best paths; 'uniform' draws them at random. Delivery is "
            f"the mean over {FLOWS} streams between honest radios at "
            f"{RATE_HZ:.0f} packets/s, measured from {MEASURE_FROM_S:.0f} s; "
            "loss is against the same field, streaming the same pairs, with "
            "nobody captured."
        ),
        charts=[
            Chart(
                title="Delivery between honest radios",
                x_label="radios captured",
                y_label="delivery ratio (mean over fields)",
                series=[
                    Series(p, list(counts), [by[p, k].mean_delivery for k in counts])
                    for p in PLACEMENTS
                ],
                y_range=(0.0, 1.0),
            ),
        ],
        table=[list(TABLE_HEADER), *table(rows)],
        params={
            "seeds": seeds,
            "behaviour": BEHAVIOUR,
            "onset_s": ONSET_S,
            "flows": FLOWS,
            "stream_rate_hz": RATE_HZ,
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = arguments(__doc__, seeds=len(SEEDS))
    parser.add_argument("--quick", action="store_true", help="three seeds")
    args = parser.parse_args(argv)
    wf.init_tracing()

    sweep = run_sweep(
        range(3 if args.quick else args.seeds),
        mac_offset=args.mac_offset,
        jobs=args.jobs,
    )
    print("Compromised-count sweep — selective forwarders, uniform vs central")
    print("  " + " | ".join(TABLE_HEADER))
    for row in table(summarise(sweep)):
        print("  " + " | ".join(str(cell) for cell in row))
    if args.export:
        print(f"wrote {write_showcase(showcase(sweep), args.export)}")


if __name__ == "__main__":
    main()
