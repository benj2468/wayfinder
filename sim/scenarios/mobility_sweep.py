"""Mobility sweep: on a field whose radios move, how often would the route a
router holds actually carry a packet, against how fast the radios move and
how fast the field advertises?

`convergence_sweep.py` times how long a *static* field takes to hold every
route, and leaves mobility out on purpose. This is its other half. A route on
a moving field ages: the next hop it names drives out of reach, and the
router keeps the route until enough adverts go missing to retire it. The
question is how much of the time the routing tables are right, not how long
they take to fill.

**The fields.** Each seed draws a field from `randomise.draw_field` in each
of two populations (`FIELDS`): *default*, `FieldRanges`' defaults, which are
mostly one or two hops deep, and *deep*, the weakest drawn radio over the
widest squares, 3 to 7 hops deep. In both, half the radios move
(`MOBILE_FRACTION`) and every mover goes at one speed. The same seed draws the
same field at every speed in `SPEEDS_M_S` (`draw_at_speed`): the same radios,
channel, start positions and waypoint routes, so speed is the only thing that
differs. Speed 0 is that field's *static twin* (`static_twin`): every radio
frozen where it started. Each field runs once per speed under each Trickle
schedule in `SCHEDULES_MS`, from the same seed.

A seed also draws the radios' Trickle jitter (`mac_seed`), the same at every
speed, so the seeds sample many OGM schedules rather than one. `--mac-offset N`
draws other jitter for the same fields. What that moved is in
`sim/README.sim.md`, "A seed does not pick the OGM schedule unless asked".

**Judging a route against the geometry.** Every `SAMPLE_MS` after `WARMUP_S`,
for every ordered pair of radios (`tally`):

- If the geometry has cut the pair apart (no chain of links of at least
  `CONNECTED_DELIVERY` noiseless delivery joins them right now), the pair is
  *unreachable*. No router could route it, so it is counted apart and left out
  of every share below.
- Otherwise the pair's route is walked hop by hop, each relay making its own
  next-hop choice (`classify_pair`), the path a packet would actually take.
  It is *working* if the walk reaches the destination over links that are all
  at least `CONNECTED_DELIVERY` right now. If not, the first fault on the walk
  names it: *no route* (the source has none), *weak link* (a hop the walk
  takes delivers from `GONE_DELIVERY` up to `CONNECTED_DELIVERY`: a grey-zone
  link the router chose, or one a mover is leaving through), *gone link* (a
  hop below `GONE_DELIVERY`: its far end is out of earshot, so the route is
  stale), *dead end* (a relay with no route onward) or *loop* (the walk comes
  back to a radio it has visited).

"Working" says every hop on the walk is a link that delivers at least half
its frames, not that a packet would most likely cross end to end: a multi-hop
route of 0.6 links delivers well under half (still fields, seeds 0-3, judged
at 60 s: 28% of working routes on deep fields and 7% on default ones had an
end-to-end noiseless product under 0.5). No traffic flows, and per-frame
fading is left out of the judgement. A weak link is "below half delivery",
not "silent": a route over a 40% link is counted broken, because a better one
would exist on any field where the pair is reachable over links of at least
half. On still fields nearly every broken route is a weak link, its noiseless
delivery around 0.4 (seeds 0-2 of the default population: medians 0.40 and
0.45, a few at 0.15-0.20), which is the router's path choice (#227), not
movement.

**What movement costs is the stale-table faults** (`MOVEMENT_FAULTS`: gone
links, dead ends and loops), not the drop in working share. Speed also
changes where the movers spend the window (a slow one stays near its start,
a fast one sweeps its whole route), so the geometry being judged differs
between speeds, and the working share moves with it for reasons that are
not staleness. A gone link is the fault a still field almost never makes
(0.1% on still deep fields, the grey zone's tail): nearly every one at speed
is a route the router kept after its next hop left. Dead ends and loops a
still field makes rarely (its static twin is the baseline), and at speed
they are relays whose tables disagree while a change propagates. A still
field's loops are transient and recurring, neighbours picking each other
for a few seconds at a time with nothing moving: that is a routing fault,
#286, and it is the baseline the stale share at speed is measured against.

Before #289, loops were most of what speed added on default fields (seeds
0-39, default schedule: 0.2% of reachable pairs still, 1.4% at 20 m/s). They
no longer are, and
`test_a_still_field_loops_no_more_than_it_did_with_289` and
`test_a_moving_field_loops_no_more_than_it_did_with_289` keep it there.

**What it finds.** Ranges over four draws of the jitter (`--mac-offset` 0,
1000, 5000, 9000), seeds 0-39, on `main` at 4fa8ac1, pooled over reachable
pairs. On default fields movement costs nothing measurable: 0.01-0.02% of
routes are stale still and 0.01-0.03% at 20 m/s. On deep fields 0.22-0.29%
are stale still and 0.88-0.94% at 20 m/s, 0.60-0.64% of it gone links. The
50-500 ms schedule, at four times the frames, brings that 20 m/s figure down
to 0.58-0.62% (offsets 0 and 1000 only). A weak link is left out: it is the
router's path choice, which a still field makes as well.

**What a schedule costs** is its steady advert traffic: frames per radio per
second over the measured window (`Mobile.frames_per_radio_s`).

Run: `uv run --group sim python sim/scenarios/mobility_sweep.py [--seeds N]
[--mac-offset N] [--export DIR]`
"""

from __future__ import annotations

import argparse
import dataclasses
import itertools
import statistics
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path

import wayfinder_py as wf
from wayfinder_sim.mobility import Static
from wayfinder_sim.node import Node
from wayfinder_sim.randomise import (
    CONNECTED_DELIVERY,
    FieldDraw,
    FieldRanges,
    draw_field,
)
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase
from wayfinder_sim.topology import shared_lan

MOBILE_FRACTION = 0.5
"""Share of each field's radios that move: the top of `FieldRanges`' default
range, so every field has movers to measure."""

FIELDS: dict[str, dict[str, tuple[float, float]]] = {
    "default": {},
    "deep": {"tx_power_dbm": (14.0, 14.0), "side_m": (1200.0, 1500.0)},
}
"""The two field populations, as overrides of `FieldRanges`' defaults.
*default* is the population every other drawn-field sweep uses; it is
shallow (most fields one or two hops deep), so few routes have a relay to
lose. *deep* takes the weakest drawn radio over the widest squares, which over
seeds 0-11 gives fields 3 to 7 hops deep."""

SPEEDS_M_S: tuple[float, ...] = (0.0, 2.0, 5.0, 10.0, 20.0)
"""Speeds every mover in a field is run at, from walking to a vehicle on a
road. 0 is the field's static twin."""

SCHEDULES_MS: tuple[tuple[int, int], ...] = ((50, 500), (200, 2000))
"""(i_min, i_max) Trickle schedules: `Node`'s default, and the fastest
`convergence_sweep.py` measured. A faster schedule retires a stale route
sooner and costs more frames; this asks how much sooner."""

DEFAULT_SCHEDULE_MS = (200, 2000)
"""The schedule the headline numbers are about."""

WARMUP_S = 20.0
"""When measuring starts: well past `convergence_sweep.py`'s settled time for
the default schedule, so cold start is not counted as staleness."""

END_S = 120.0
"""How long each run lasts. At 2 m/s a mover covers 200 m of its route in the
measured window, at 20 m/s 2 km: several times the field's side."""

SAMPLE_MS = 500
"""How often the routes are judged."""

SEEDS = tuple(range(40))

GONE_DELIVERY = 0.05
"""Below this noiseless delivery a hop is *gone*: one frame in twenty or
fewer arrives, so its far end is out of earshot rather than in the grey
zone. The weakest hop a router chose on a still field (seeds 0-2) delivered
0.15, three times this."""

PAIR_STATES = ("working", "no_route", "weak_link", "gone_link", "dead_end", "loop")
"""What a reachable pair's route can be, in `classify_pair`'s terms."""

MOVEMENT_FAULTS = ("gone_link", "dead_end", "loop")
"""The `PAIR_STATES` a stale routing table makes: a next hop that has left,
or relays whose tables disagree. Their share at speed, against the static
twin's, is what movement costs (`SpeedRow.movement_share`)."""

Delivery = Callable[[str, str], float]
"""`delivery(a, b)`: the noiseless delivery probability of the link between
radios `a` and `b` at the instant being judged."""
NextHops = Mapping[str, Mapping[str, str]]
"""`next_hops[node][dest]`: the neighbour `node` forwards to `dest` through.
A dest missing from `node`'s map is one it has no route to."""


def classify_pair(next_hops: NextHops, delivery: Delivery, src: str, dst: str) -> str:
    """Walk `src`'s route to `dst` through each relay's own next hop and
    name it, one of `PAIR_STATES`: the first fault a packet would hit, or
    `"working"` if it reaches `dst` over links that each deliver at least
    `CONNECTED_DELIVERY`."""
    hop = next_hops.get(src, {}).get(dst)
    if hop is None:
        return "no_route"
    here, seen = src, {src}
    while True:
        d = delivery(here, hop)
        if d < GONE_DELIVERY:
            return "gone_link"
        if d < CONNECTED_DELIVERY:
            return "weak_link"
        if hop == dst:
            return "working"
        if hop in seen:
            return "loop"
        seen.add(hop)
        here = hop
        hop = next_hops.get(here, {}).get(dst)
        if hop is None:
            return "dead_end"


def _components(names: Sequence[str], delivery: Delivery) -> dict[str, int]:
    component: dict[str, int] = {}
    for root in names:
        if root in component:
            continue
        component[root] = len(component)
        label = component[root]
        frontier = [root]
        while frontier:
            u = frontier.pop()
            for v in names:
                if v not in component and delivery(u, v) >= CONNECTED_DELIVERY:
                    component[v] = label
                    frontier.append(v)
    return component


def tally(names: Sequence[str], next_hops: NextHops, delivery: Delivery) -> Counter:
    """Count every ordered pair of `names` into `PAIR_STATES` and
    `"unreachable"` (no chain of links of at least `CONNECTED_DELIVERY` joins
    them), at one instant. Every key is present, zero or not."""
    counts = Counter(dict.fromkeys((*PAIR_STATES, "unreachable"), 0))
    component = _components(names, delivery)
    for src, dst in itertools.permutations(names, 2):
        if component[src] != component[dst]:
            counts["unreachable"] += 1
        else:
            counts[classify_pair(next_hops, delivery, src, dst)] += 1
    return counts


def draw_at_speed(seed: int, speed_m_s: float, *, field: str = "default") -> FieldDraw:
    """Seed `seed`'s field from the `FIELDS` population `field`, with every
    mover at `speed_m_s`; at 0, its static twin. The speed range is pinned,
    and `draw_field` draws a pinned value from the same point in its stream,
    so every speed draws the same field."""
    if speed_m_s == 0.0:
        return static_twin(draw_at_speed(seed, SPEEDS_M_S[-1], field=field))
    ranges = FieldRanges(
        mobile_fraction=(MOBILE_FRACTION, MOBILE_FRACTION),
        speed_m_s=(speed_m_s, speed_m_s),
        **FIELDS[field],
    )
    return draw_field(seed, ranges)


def static_twin(draw: FieldDraw) -> FieldDraw:
    """`draw` with every radio frozen where it starts."""
    return dataclasses.replace(
        draw, mobilities=tuple(Static(m.position(0.0)) for m in draw.mobilities)
    )


@dataclasses.dataclass(frozen=True)
class Mobile:
    """One field at one speed under one schedule: pair-samples over the
    measured window."""

    seed: int
    field: str
    """Which of `FIELDS` the field was drawn from."""
    nodes: int
    speed_m_s: float
    trickle_ms: tuple[int, int]
    states: Mapping[str, int]
    """Pair-samples in each of `PAIR_STATES`, summed over the window."""
    unreachable: int
    """Pair-samples the geometry had cut apart."""
    frames_per_radio_s: float

    @property
    def reachable(self) -> int:
        """Pair-samples the routers could have routed."""
        return sum(self.states.values())

    @property
    def working_share(self) -> float:
        """Share of reachable pair-samples whose route worked; 1.0 if there
        were none to route."""
        return self.states["working"] / self.reachable if self.reachable else 1.0


def _next_hops(sim: Simulation, names: Sequence[str]) -> dict[str, dict[str, str]]:
    # One table read per radio, not one per pair: `Simulation.next_hop` scans
    # the whole originator table for each question.
    hops: dict[str, dict[str, str]] = {}
    for n in names:
        row: dict[str, str] = {}
        for record in sim.driver(n).originator_table():
            if record.best_next_hop is None:
                continue
            dest = sim.node_for_mac(record.originator)
            hop = sim.node_for_mac(record.best_next_hop)
            if dest is not None and hop is not None:
                row[dest] = hop
        hops[n] = row
    return hops


def run_field(
    draw: FieldDraw,
    trickle_ms: tuple[int, int],
    *,
    speed_m_s: float,
    field: str = "default",
    end_s: float = END_S,
    warmup_s: float = WARMUP_S,
    mac_seed: int | None = None,
) -> Mobile:
    """Run `draw` with every radio on `trickle_ms` and no traffic, and judge
    every pair's route every `SAMPLE_MS` from `warmup_s` to `end_s`.
    `speed_m_s` and `field` only label the result; the draw's mobilities
    are what move. `mac_seed` draws the radios' OGM schedule (`Simulation`'s
    parameter of that name)."""
    names = list(draw.names)
    nodes = [
        Node(n, mobility=m, trickle=trickle_ms) for n, m in zip(names, draw.mobilities)
    ]
    sim = Simulation(
        nodes, shared_lan(names, draw.radio), seed=draw.seed, mac_seed=mac_seed
    )
    totals: Counter = Counter(dict.fromkeys((*PAIR_STATES, "unreachable"), 0))
    frames_at: list[tuple[float, int]] = []

    def judge(s: Simulation) -> int:
        t = s.env.now / 1000.0
        if t < warmup_s:
            return 0
        totals.update(tally(names, _next_hops(s, names), _deliveries(draw, t)))
        frames_at.append((t, sum(s.tx_frames(n) for n in names)))
        return 0

    sim.record("judged", judge)
    sim.run(until_s=end_s, sample_interval_ms=SAMPLE_MS)

    fps = 0.0
    if len(frames_at) >= 2:
        (t0, f0), (t1, f1) = frames_at[0], frames_at[-1]
        if t1 > t0:
            fps = (f1 - f0) / (len(names) * (t1 - t0))
    return Mobile(
        seed=draw.seed,
        field=field,
        nodes=draw.node_count,
        speed_m_s=speed_m_s,
        trickle_ms=trickle_ms,
        states={s: totals[s] for s in PAIR_STATES},
        unreachable=totals["unreachable"],
        frames_per_radio_s=fps,
    )


def _deliveries(draw: FieldDraw, t_s: float) -> Delivery:
    positions = {n: m.position(t_s) for n, m in zip(draw.names, draw.mobilities)}
    cache: dict[frozenset[str], float] = {}

    def delivery(a: str, b: str) -> float:
        key = frozenset((a, b))
        if key not in cache:
            rssi = (
                draw.radio.tx_power_dbm
                + draw.radio.rx_gain_dbi
                - draw.radio.path_loss_db(positions[a].distance_to(positions[b]))
            )
            cache[key] = draw.radio.delivery_probability(rssi)
        return cache[key]

    return delivery


@dataclasses.dataclass(frozen=True)
class SpeedRow:
    """Every run of one field population under one schedule at one speed."""

    field: str
    trickle_ms: tuple[int, int]
    speed_m_s: float
    runs: int
    median_working_share: float
    """The median field's share of working pair-samples."""
    shares: Mapping[str, float]
    """Each of `PAIR_STATES`' share of every reachable pair-sample pooled
    over the runs, so a bigger field weighs more."""
    unreachable_share: float
    """Share of all pair-samples the geometry had cut apart."""
    frames_per_radio_s: float

    @property
    def movement_share(self) -> float:
        """Share of reachable pair-samples in `MOVEMENT_FAULTS`, pooled."""
        return sum(self.shares[s] for s in MOVEMENT_FAULTS)


def summarise(runs: Sequence[Mobile]) -> list[SpeedRow]:
    """One row per field population, schedule and speed: populations and
    schedules in the order first seen, speeds ascending."""
    groups: dict[tuple[str, tuple[int, int], float], list[Mobile]] = {}
    for r in runs:
        groups.setdefault((r.field, r.trickle_ms, r.speed_m_s), []).append(r)
    fields = list(dict.fromkeys(r.field for r in runs))
    schedules = list(dict.fromkeys(r.trickle_ms for r in runs))
    rows = []
    for (field, trickle, speed), group in sorted(
        groups.items(),
        key=lambda kv: (fields.index(kv[0][0]), schedules.index(kv[0][1]), kv[0][2]),
    ):
        reachable = sum(r.reachable for r in group)
        everything = reachable + sum(r.unreachable for r in group)
        rows.append(
            SpeedRow(
                field=field,
                trickle_ms=trickle,
                speed_m_s=speed,
                runs=len(group),
                median_working_share=statistics.median(r.working_share for r in group),
                shares={
                    s: (
                        sum(r.states[s] for r in group) / reachable
                        if reachable
                        else 0.0
                    )
                    for s in PAIR_STATES
                },
                unreachable_share=(
                    sum(r.unreachable for r in group) / everything
                    if everything
                    else 0.0
                ),
                frames_per_radio_s=statistics.mean(r.frames_per_radio_s for r in group),
            )
        )
    return rows


def run_sweep(
    seeds: Iterable[int] = SEEDS,
    speeds: Sequence[float] = SPEEDS_M_S,
    schedules: Sequence[tuple[int, int]] = SCHEDULES_MS,
    fields: Sequence[str] = tuple(FIELDS),
    *,
    end_s: float = END_S,
    mac_offset: int = 0,
) -> tuple[list[Mobile], list[tuple[str, int]]]:
    """Every seed of every field population at every speed under every
    schedule, each seed on OGM jitter of its own (`mac_seed = seed +
    mac_offset`): another `mac_offset` is another draw of the jitter over the
    same fields. Returns the runs and the `(field, seed)`s that could not be
    drawn."""
    runs: list[Mobile] = []
    skipped: list[tuple[str, int]] = []
    for field in fields:
        for seed in seeds:
            try:
                draws = {s: draw_at_speed(seed, s, field=field) for s in speeds}
            except ValueError:
                skipped.append((field, seed))
                continue
            for trickle in schedules:
                runs.extend(
                    run_field(
                        d,
                        trickle,
                        speed_m_s=s,
                        field=field,
                        end_s=end_s,
                        mac_seed=seed + mac_offset,
                    )
                    for s, d in draws.items()
                )
    return runs, skipped


def _label(trickle_ms: tuple[int, int]) -> str:
    return f"{trickle_ms[0]}–{trickle_ms[1]} ms"


def _speed(speed_m_s: float) -> str:
    return "static" if speed_m_s == 0.0 else f"{speed_m_s:g} m/s"


def _pct(share: float) -> str:
    return f"{100 * share:.1f}%"


def print_summary(runs: Sequence[Mobile], skipped: Sequence[tuple[str, int]]) -> None:
    print("Mobility sweep — drawn fields, half the radios moving, no traffic")
    if skipped:
        print(f"  skipped (no connected placement): {list(skipped)}")
    print(
        "  field    schedule          speed     runs  median working  "
        + "  ".join(f"{s:>9}" for s in PAIR_STATES)
        + "  unreachable  frames/s/radio"
    )
    for row in summarise(runs):
        print(
            f"  {row.field:<7}  {_label(row.trickle_ms):<16}  {_speed(row.speed_m_s):>8}"
            f"  {row.runs:>5}  {_pct(row.median_working_share):>14}  "
            + "  ".join(f"{_pct(row.shares[s]):>9}" for s in PAIR_STATES)
            + f"  {_pct(row.unreachable_share):>11}  {row.frames_per_radio_s:>14.2f}"
        )


def _ends(rows: Sequence[SpeedRow], field: str) -> tuple[SpeedRow, SpeedRow]:
    """`field`'s still and fastest rows under the default schedule (or the
    first schedule it was run under)."""
    mine = [r for r in rows if r.field == field]
    at_default = [r for r in mine if r.trickle_ms == DEFAULT_SCHEDULE_MS] or [
        r for r in mine if r.trickle_ms == mine[0].trickle_ms
    ]
    return (
        min(at_default, key=lambda r: r.speed_m_s),
        max(at_default, key=lambda r: r.speed_m_s),
    )


def showcase(runs: Sequence[Mobile], *, seeds: int) -> Showcase:
    """The results-page entry: how much of the time a held route works, by
    field depth, speed and schedule, and what the broken ones are."""
    rows = summarise(runs)
    fields = list(dict.fromkeys(r.field for r in rows))
    shown = "deep" if "deep" in fields else fields[0]
    still, fastest = _ends(rows, shown)
    shallow_still, _ = _ends(rows, fields[0])
    schedules = list(dict.fromkeys(r.trickle_ms for r in rows))
    breakdown = [
        r for r in rows if r.field == shown and r.trickle_ms == still.trickle_ms
    ]
    return Showcase(
        slug="mobility-sweep",
        title="When radios move, how often is the route right?",
        category="planning",
        scenario="sim/scenarios/mobility_sweep.py",
        question=(
            "Once a field has converged and half its radios start moving, how much of "
            "the time would the route a radio holds actually carry a packet, and how "
            "does that fall with speed and with how fast the field advertises?"
        ),
        headlines=[
            Headline(
                _pct(still.median_working_share),
                f"median share of routes that work on a still {shown} field",
                f"{_label(still.trickle_ms)} adverts, {still.runs} fields",
            ),
            Headline(
                _pct(still.shares["weak_link"]),
                f"of reachable pairs on still {shown} fields route over a grey-zone "
                "hop (under half delivery)",
                f"pooled; {_pct(shallow_still.shares['weak_link'])} on {fields[0]} fields",
            ),
            Headline(
                _pct(fastest.movement_share),
                f"of routes are stale (a next hop out of earshot, a dead end or a "
                f"loop), movers at {_speed(fastest.speed_m_s)}",
                f"pooled, same {shown} fields; {_pct(still.movement_share)} still",
            ),
        ],
        summary=(
            f"On still {shown} fields a median {_pct(still.median_working_share)} of "
            f"routes work. Most of the rest cross a grey-zone link the router chose with "
            f"nothing moving. With movers at {_speed(fastest.speed_m_s)}, "
            f"{_pct(fastest.movement_share)} of routes are stale, against "
            f"{_pct(still.movement_share)} still."
        ),
        method=(
            f"Each of {seeds} seeds draws a field from wayfinder_sim.randomise in each "
            "of two populations: default (6 to 24 radios, 0.4 to 1.5 km, 14 to 24 dBm) "
            "and deep (14 dBm over 1.2 to 1.5 km), on a 2.4 GHz channel with fading, "
            f"{MOBILE_FRACTION:.0%} of the radios following waypoint routes. Each "
            "seed also draws the radios' random advert timing. Each field "
            f"runs with its movers at {', '.join(_speed(s) for s in SPEEDS_M_S)}, under "
            f"each Trickle schedule ({', '.join(_label(s) for s in schedules)}), with no "
            f"traffic, for {END_S:.0f} s. From {WARMUP_S:.0f} s, every {SAMPLE_MS} ms, "
            "every ordered pair's route is walked hop by hop through each relay's own "
            "choice. It works if every hop is a link that delivers at least half its "
            "frames without fading at that moment. A hop under half is a weak link; "
            f"one under {GONE_DELIVERY:.0%} is gone, its far end out of earshot. "
            "Pairs no working chain joins are unreachable and left out. No packet is "
            "sent, and working means every hop delivers at least half, not that "
            "the route as a whole does."
        ),
        charts=[
            Chart(
                title="Routes that work, by speed",
                x_label="mover speed (m/s)",
                y_label="median share of reachable pairs with a working route",
                series=[
                    Series(
                        f"{f}, {_label(t)}",
                        [
                            r.speed_m_s
                            for r in rows
                            if (r.field, r.trickle_ms) == (f, t)
                        ],
                        [
                            round(r.median_working_share, 4)
                            for r in rows
                            if (r.field, r.trickle_ms) == (f, t)
                        ],
                        kind="line",
                    )
                    for f in fields
                    for t in schedules
                ],
                caption="Speed 0 is each field's static twin: the same radios frozen where they start.",
            ),
            Chart(
                title="What a route that does not work is",
                x_label="mover speed (m/s)",
                y_label=f"share of reachable pairs, {shown} fields, "
                f"{_label(still.trickle_ms)}",
                series=[
                    Series(
                        state.replace("_", " "),
                        [r.speed_m_s for r in breakdown],
                        [round(r.shares[state], 4) for r in breakdown],
                        kind="line",
                    )
                    for state in PAIR_STATES
                    if state != "working"
                ],
                caption="Pooled over every field's pair-samples, so a bigger field weighs more.",
            ),
        ],
        table=[
            [
                "fields",
                "schedule",
                "speed",
                "runs",
                "median working",
                *(s.replace("_", " ") for s in PAIR_STATES),
                "unreachable",
                "frames/s/radio",
            ]
        ]
        + [
            [
                r.field,
                _label(r.trickle_ms),
                _speed(r.speed_m_s),
                r.runs,
                _pct(r.median_working_share),
                *(_pct(r.shares[s]) for s in PAIR_STATES),
                _pct(r.unreachable_share),
                round(r.frames_per_radio_s, 2),
            ]
            for r in rows
        ],
        params={
            "seeds": seeds,
            "fields": {
                k: {n: list(v) for n, v in o.items()} for k, o in FIELDS.items()
            },
            "speeds_m_s": list(SPEEDS_M_S),
            "schedules_ms": [list(s) for s in SCHEDULES_MS],
            "mobile_fraction": MOBILE_FRACTION,
            "gone_delivery": GONE_DELIVERY,
            "warmup_s": WARMUP_S,
            "end_s": END_S,
            "sample_ms": SAMPLE_MS,
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=len(SEEDS))
    parser.add_argument(
        "--mac-offset",
        type=int,
        default=0,
        help="draw every seed's OGM jitter from seed + this, over the same fields",
    )
    parser.add_argument(
        "--export", type=Path, help="write showcase JSON into this directory"
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    runs, skipped = run_sweep(seeds=range(args.seeds), mac_offset=args.mac_offset)
    print_summary(runs, skipped)
    for r in runs:
        print(
            f"  {r.field:<7} seed {r.seed:>2} {_label(r.trickle_ms):<14}"
            f" {_speed(r.speed_m_s):>8} radios {r.nodes:>2}"
            f" working {_pct(r.working_share)} {dict(r.states)}"
            f" unreachable {r.unreachable}",
            flush=True,
        )
    if args.export and runs:
        drawn = len({r.seed for r in runs})
        path = write_showcase(showcase(runs, seeds=drawn), args.export)
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
