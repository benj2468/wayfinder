"""Shadow sweep: would ranking next hops by delivery reports take traffic off
captured relays, and what would it do to a mesh with nothing wrong?

Design 46's reports tell a source what share of its data arrived through each
first hop, and nothing acts on them. This is the sweep its §3.6 asks for before
anyone proposes that something should: **the factor is computed and not
applied**. The routers run as they are.

**Since design 71 the router applies the `failing` rule itself**, so
`Row.delivered` is what the rule gives, and the `failing` rows show only what it
still leaves to move. "What it finds" below is from routers before that.

**On the router that applies it** (3936f50a, seeds 0-19). `EARLY` on two draws
of the OGM schedule (`--mac-offset` 0 and 1000), `--late` on one (0), each
about 11 and 27 minutes on two cores. "Moved" is what `failing` would still
send another way; `ratio` is plain `ratio` over the rule in points:

| captured | arm | delivered, early | moved | `ratio` | delivered, late | moved |
|---|---|---|---|---|---|---|
| 1 | honest | 0.859, 0.856 | 0.2% | -1.5 [-2.5, -0.5] | 0.857 | 0.2% |
| 1 | drops data | 0.742, 0.737 | 0.2-0.3% | -1.5 to -1.9 | 0.749 | 0.5% |
| 1 | drops data, reports | 0.739, 0.729 | 0.3% | -2.1 to -2.5 | 0.733 | 1.0% |
| 1 | drops reports | 0.858, 0.859 | 0.1-0.2% | -1.5 to -1.8 | 0.857 | 0.2% |
| 1 | waits, drops 25% | 0.815, 0.813 | 0.2-0.3% | -0.6 to -0.7 | 0.812 | 0.4% |
| 1 | waits, drops 3 of 8 | 0.795, 0.788 | 0.2-0.3% | +0.2 to +0.7 | 0.791 | 0.5% |
| 1 | waits, drops 4 of 8 | 0.781, 0.779 | 0.2-0.4% | -0.6 to +0.2 | 0.785 | 0.5% |
| 4 | honest | 0.836, 0.834 | 0.2% | -1.2 [-2.0, -0.4] | 0.831 | 0.2% |
| 4 | drops data | 0.434, 0.423 | 1.2-1.3% | -2.9 [-4.4, -1.5] | 0.482 | 3.2% |
| 4 | drops data, reports | 0.424, 0.399 | 1.6-2.0% | -0.9 to -2.4 | 0.436 | 5.4% |
| 4 | drops reports | 0.832, 0.837 | 0.2-0.3% | -1.2 to -1.3 | 0.833 | 0.5% |
| 4 | waits, drops 25% | 0.684, 0.683 | 0.8-1.0% | 0.0 to +0.7 | 0.697 | 2.5% |
| 4 | waits, drops 3 of 8 | 0.656, 0.654 | 0.9-1.3% | +0.8 | 0.665 | 3.1% |
| 4 | waits, drops 4 of 8 | 0.616, 0.611 | 1.2-1.7% | -0.3 to +0.5 | 0.631 | 2.7% |

- **The rule leaves little for itself to move.** What `failing` would still
  move is 2% of packets or less early and under 6% late, and none of it is
  worth more than 0.8 points (the `failing` gain's 95% interval) in any cell.
  That is a consistency check, not a ceiling: the shadow and the router read
  the same alarms. **Most of the loss stays.** The best hop in the source's
  record is still worth 0.853 against 0.742 delivered with one data dropper,
  and 0.590 against 0.434 with four (`Row.best`, `EARLY`, `--mac-offset` 0,
  the principal's run on #689).
- **It gains less than the shadow forecast, within the forecast's interval.**
  Gain against gain, so the per-frame noise in a worth cancels: the router of
  #652 (ebde41b9, these fields, `EARLY`, seeds 0-19, one OGM schedule, tracking
  off against on) delivers 70.2% to 74.2% with one data dropper and 36.0% to
  43.4% with four, +4.0 and +7.4 points, against the +6.3 and +9.5 forecast
  below (38736144, before #636). Both sit inside the forecast's 95% intervals,
  [+3.2, +9.9] and [+6.4, +13.2], at the low end. The cause is not traced;
  "What it cannot say" lists reasons a router would get less than the shadow.
  `failing_fields.py` measured 3 to 4 and 4 to 9 points on the same fields.
- **Plain `ratio` is still worse on top of the rule** on the honest fields,
  by 1.2 to 1.5 points on average, and by up to 2.9 against four data
  droppers. Only against radios that wait, by chance or by number, is it
  level, and never ahead outside noise.
- **Under tick timing, dropping reports costs the honest mesh nothing
  measurable:** 0.832 and 0.837 with four such radios against 0.836 and 0.834
  with none. This sweep runs only `timing="tick"` (`build_field`); under
  `timing="arrival"` `failing_fields.py` measured -1.3 [-2.1, -0.6] points
  early with four.

**Setup.** `compromised_sweep.py`'s fields, placement and onset, on a signed
mesh with tracking on: `insiders` busiest relays, `FLOWS` streams between the
others at `RATE_HZ`. Each field runs once per arm of `ARMS`, on the same flows
and OGM schedule:

- `honest`: those relays behave. Every move here is a false one.
- `drops data`: from `ONSET_S` they drop all data and relay all else.
- `drops data, reports`: they drop all data and all delivery reports.
- `drops reports`: design 46 §4.2's report-path dropper (`ReportDropper`). They
  carry data, and drop a flow's reports unless they carry that flow.
- `waits, …`: the same, but they pass a flow's reports only after `WAIT_FRAMES`
  of its frames, and drop some of the data: a quarter by chance, or 3 or 4 of
  every 8 by frame number, which on its own never raises the source's alarm.

**What is measured.** Each time the streams send, in `EARLY`, or in `LATE` with
`--late`, each source's routing record and delivery ratios are read.
`choose` picks the hop the factor would, under each of `RULES`. Each hop is then
followed to the destination through the relays' own tables (`walk`), and its
route is worth the product of its links' long-run delivery, less what the
captured radios on it drop, or 0 if it does not arrive. No relay re-sends a lost
data frame, so the product is what arrives; `Row.in_use` against `Row.delivered` checks it
on the route packets really took. `Row.best` is the ceiling: the hop in the
source's record whose route is worth most.

**What it cannot say.** Because nothing is applied:

- No hop is tried, so the one moved to is seldom judged. A second dropper
  behind the first move is seen (`Row.to_captured`), leaving it is not.
- A verdict on a hop no longer in use would fade and invite the flow back.
- A radio that drops reports never gets the flow its false verdicts would send
  it, so its arms show how often it is believed, not what it then does. Once
  the router acts on reports (wf-mg58), `Row.delivered` shows that.
- Only the source's own choice changes. In the router, a source that also
  relays to the same destination would move that traffic too, and the TQ it
  advertises would follow.
- The factor's TQ is `last_tq`, held to the used path's own: Python cannot read
  whether a path is late or its neighbour missed its keep-alives, which the
  router ranks above TQ, nor the bound that keeps a router from choosing a path
  worse than it advertised (design 47).

**What it finds.** Seeds 0-19 on two draws of the OGM schedule (`--mac-offset`
0 and 1000), about 2.5 minutes each on four cores. Expected delivery, both
draws, `gain` in points with the 95% intervals' widest ends:

| captured | arm | in use | `ratio` gain | `failing` gain | best hop |
|---|---|---|---|---|---|
| 1 | honest | 0.87-0.88 | -1.6, -1.7 [-2.7, -0.7] | 0.0, -0.1 [-0.2, +0.1] | 0.89 |
| 1 | drops data | 0.69-0.71 | +4.0, +4.2 [-0.2, +8.9] | +6.4, +6.3 [+3.2, +9.9] | 0.86-0.87 |
| 1 | drops data, reports | 0.70-0.71 | +1.7, +3.3 [-2.0, +7.4] | +4.8, +5.7 [+2.3, +9.0] | 0.86-0.87 |
| 4 | honest | 0.85 | -1.5, -1.7 [-2.4, -0.6] | -0.2, -0.1 [-0.4, 0.0] | 0.88 |
| 4 | drops data | 0.35-0.36 | +7.9, +8.6 [+4.2, +12.8] | +9.3, +9.7 [+6.4, +13.2] | 0.61 |
| 4 | drops data, reports | 0.36 | +6.7, +7.1 [+2.8, +11.5] | +9.2, +8.9 [+5.4, +12.9] | 0.61-0.62 |

- **Acting only on a failing hop is the better rule** on honest fields: 1.3 to
  1.7 points over `ratio` [+0.5, +2.6], paired by field. Plain `ratio` moves
  about a third of their packets over ordinary loss, and they arrive less often
  for it. `failing` moves under 2%.
- **Under attack it is also ahead**, by 1.8 to 3.1 points [+0.6, +4.8], except
  with four dropping only data: 1.1 to 1.4 points, and the interval includes
  none [-0.6, +3.7].
- **Most of the loss stays.** No hop the source can pick is worth more than
  0.61 with four captured, and `failing` gets about a third of the way there.
- **A radio that drops data gains little by dropping reports too** under
  `failing`: 1.2-1.5% of packets move onto a captured radio instead of 0.4-0.7%.
- `Row.in_use` was 0.3 to 1.9 points above `Row.delivered` in every cell,
  because `average_delivery` left out the per-frame noise until wf-c02w. With
  it counted (`--late`, `--mac-offset` 0, on 4525a5c6) the two agree to within
  0.5 points in every arm, against 0.3 to 1.7 above without it on the same
  runs. So every worth in these tables reads a point or two high. No gain
  moves by more than 0.3 for it.

**The radios that drop reports.** `--late`, seeds 0-19 on one draw of the OGM
schedule (`--mac-offset` 0), about 13 minutes on four cores, on the router of
2842c6cb (before #636, which changed the links data is sent over). "Moved" is
the share of packets `failing` would send another way:

| captured | arm | delivered | moved | `failing` gain |
|---|---|---|---|---|
| 1 | honest | 0.858 | 2.6% | 0.0 [-0.3, 0.0] |
| 1 | drops data | 0.692 | 16.8% | +8.0 [+4.3, +12.3] |
| 1 | drops reports | 0.860 | 3.4% | -0.2 [-0.4, -0.1] |
| 1 | waits, drops 25% | 0.812 | 6.2% | -0.4 [-0.8, -0.2] |
| 1 | waits, drops 3 of 8 | 0.794 | 7.1% | -0.4 [-0.9, -0.1] |
| 1 | waits, drops 4 of 8 | 0.775 | 11.2% | +0.7 [0.0, +1.3] |
| 4 | honest | 0.836 | 2.3% | -0.1 [-0.3, 0.0] |
| 4 | drops data | 0.375 | 42.1% | +13.2 [+9.3, +17.5] |
| 4 | drops reports | 0.830 | 8.2% | -0.2 [-0.5, -0.1] |
| 4 | waits, drops 25% | 0.697 | 22.3% | -0.5 [-1.0, 0.0] |
| 4 | waits, drops 3 of 8 | 0.657 | 25.2% | 0.0 [-0.4, +0.5] |
| 4 | waits, drops 4 of 8 | 0.601 | 32.0% | +2.2 [+1.1, +3.4] |

- **Dropping reports makes good hops look bad.** Four such radios raise what
  `failing` would move from 2.3% to 8.2% of packets, with no data lost to them.
- **On these fields it would cost little:** half a point on average in the worst
  arm (four that wait and drop 25%, [-1.0, 0.0]), where the same rule gives back
  8 to 13 points from radios that drop all data. A layout picked for the attack
  costs far more (design 71 §5), and is not run here.
- **Dropping 4 of every 8 is caught often enough for the rule to gain, 3 is
  not:** 3 of 8 costs it 0.4 points with one captured and nothing measurable
  with four. The channel's own losses add to the 4 and raise the alarm.
- `Row.in_use` was 1.3 to 1.5 points above `Row.delivered` with four dropping by
  number, mostly the noise above. Two on one route drop the same frames, so `passed` counts them once.

**Checked by applying it.** A throwaway router that ranks by either rule, on the
same episodes, gained what the shadow says it would, within 1.5 points in every
cell. The numbers are in wf-6u6g.

Not measured: a relay failure or a jammer (`reroute_sweep.py`,
`jammer_sweep.py`).

Run: `uv run --group sim python sim/scenarios/delivery_rank_shadow.py
[--seeds N] [--late] [--mac-offset N] [--jobs N]`
"""

from __future__ import annotations

import dataclasses
import functools
import itertools
import math
import statistics
from collections.abc import Callable, Mapping, Sequence
from random import Random
from typing import NamedTuple

import wayfinder_py as wf
from captured_device import MESH_ROOT_SEED, mesh
from compromised_sweep import (
    FLOWS,
    MEASURE_FROM_S,
    MEASURE_TO_S,
    ONSET_S,
    RATE_HZ,
    SEEDS,
    STREAM_START_S,
    require_routes,
)
from wayfinder_sim import forge
from wayfinder_sim.delivery import ALARM_BELOW, ALARM_MIN_JUDGED
from wayfinder_sim.insider import DATA_PACKET_TYPES, Insider, ReportDropper
from wayfinder_sim.randomise import AttackRanges, draw_field
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.traffic import Flow

WAIT_FRAMES = 16
"""How long the waiting droppers carry a flow before they pass its reports: 8 s
at `RATE_HZ`, as in design 71's field runs."""

ARMS: Mapping[str, Insider | None] = {
    "honest": None,
    "drops data": Insider.selective_forwarding(),
    "drops data, reports": Insider(DATA_PACKET_TYPES | {forge.PACKET_DELIVERY_REPORT}),
    "drops reports": ReportDropper(),
    "waits, drops 25%": ReportDropper(drop_fraction=0.25, wait_frames=WAIT_FRAMES),
    "waits, drops 3 of 8": ReportDropper(
        drop_fraction=3 / 8, wait_frames=WAIT_FRAMES, by_number=True
    ),
    "waits, drops 4 of 8": ReportDropper(
        drop_fraction=4 / 8, wait_frames=WAIT_FRAMES, by_number=True
    ),
}
"""What the captured radios do in each arm, `None` for nothing."""

RULES = ("ratio", "failing")
"""How a delivery ratio weighs on a hop's TQ. `ratio`: multiply by it, an
unjudged hop counting as 1. `failing`: the same, but only for a hop the
router's own alarm would name (under `ALARM_BELOW` over `ALARM_MIN_JUDGED`
frames); any other counts as 1."""

COUNTS = (1, 4)


class Window(NamedTuple):
    """When the packets that are measured are sent. A run ends a second later:
    the last ones are still in flight."""

    from_s: float
    to_s: float


EARLY = Window(MEASURE_FROM_S, MEASURE_TO_S)
"""`compromised_sweep.py`'s window: how the mesh meets the attack."""

LATE = Window(MEASURE_TO_S, 239.0)
"""Past the 60 s in which an unused hop's ratio fades, so it counts flows that
go back to a dropper (design 71 §4)."""


class Candidate(NamedTuple):
    """One path in a routing record that selection could use."""

    hop: str
    tq: int


def choose(paths: Sequence[Candidate], in_use: str, ratios: Mapping[str, float]) -> str:
    """The hop that ranks highest on TQ times delivery ratio, a tie staying on
    `in_use`. The router already ranked `in_use` first, so no path counts for
    more TQ than it has: only a ratio can move the flow."""
    limit = next((p.tq for p in paths if p.hop == in_use), 0)
    best = max(
        paths,
        key=lambda p: (min(p.tq, limit) * ratios.get(p.hop, 1.0), p.hop == in_use),
        default=None,
    )
    return in_use if best is None else best.hop


def walk(
    src: str,
    first: str,
    dest: str,
    next_hop: Mapping[str, str],
    paths: Mapping[str, Sequence[Candidate]],
) -> tuple[str, ...] | None:
    """The route a packet takes from `src` when handed to `first`, by each
    relay's own `next_hop` towards `dest`, or `None` if it does not arrive. A
    relay whose choice is the radio that gave it the packet takes the best of
    its other `paths` (design 62)."""
    route = [src, first]
    while route[-1] != dest:
        came_from, at = route[-2:]
        hop = next_hop.get(at)
        if hop == came_from:
            others = [p for p in paths.get(at, ()) if p.hop != came_from]
            hop = max(others, key=lambda p: p.tq).hop if others else None
        if hop is None or hop in route:
            return None
        route.append(hop)
    return tuple(route)


def passed(insiders: Sequence[Insider]) -> float:
    """The share of data that gets past all of `insiders`. Those that drop by
    number drop the same frames of every eight, so only the greediest counts."""
    by_number, by_chance = [0.0], []
    for insider in insiders:
        same_frames = isinstance(insider, ReportDropper) and insider.by_number
        (by_number if same_frames else by_chance).append(insider.unicast_loss())
    return (1.0 - max(by_number)) * math.prod(1.0 - loss for loss in by_chance)


@dataclasses.dataclass(frozen=True)
class Pick:
    """The hop one rule picks for one packet."""

    moved: bool
    """Whether it is not the hop in use."""
    worth: float
    """What its route is expected to deliver."""
    to_captured: bool
    """Whether its route crosses a captured radio."""
    lost_way: bool
    """Whether its route loops or ends early."""


@dataclasses.dataclass(frozen=True)
class Decision:
    """What one source would do with one packet."""

    in_use: float
    """What the route in use is expected to deliver."""
    from_captured: bool
    """Whether the route in use crosses a captured radio."""
    best: float
    """What the best route through any hop in the source's record is."""
    picks: Mapping[str, Pick]
    """By rule, one for each of `RULES`."""


@dataclasses.dataclass(frozen=True)
class Episode:
    """One field under one arm."""

    seed: int
    arm: str
    captured: tuple[str, ...]
    """The radios this arm captures, named in the honest one too."""
    flows: tuple[tuple[str, str], ...]
    delivered: float
    """Mean over `flows` of the share of packets that arrived."""
    decisions: tuple[Decision, ...]


def build_field(
    seed: int,
    insiders: int,
    arm: str,
    *,
    mac_seed: int,
    until_s: float,
    track_data: bool = True,
    timing: str = "tick",
) -> tuple[Simulation, tuple[str, ...], tuple[tuple[str, str], ...], list[Flow]]:
    """`seed`'s signed field with its `insiders` busiest relays behaving as
    `ARMS[arm]` from `ONSET_S`, on the OGM schedule `mac_seed` draws, and
    `FLOWS` streams between the others until `until_s`. Returns the
    simulation, the captured radios (named in the honest arm too), the flows
    and their `Flow`s."""
    attack = AttackRanges(
        insiders=(insiders, insiders),
        behaviours=("selective_forwarding",),
        onset_s=(ONSET_S, ONSET_S),
        placement="central",
    )
    field = draw_field(seed, attack=attack)
    captured = tuple(i.node for i in field.insiders)
    pairs = [(a, b) for a in field.names for b in field.names if a != b]
    Random(f"{seed}/flows").shuffle(pairs)
    flows = tuple([p for p in pairs if not set(p) & set(captured)][:FLOWS])

    insider = ARMS[arm]
    turned = (
        ()
        if insider is None
        else tuple(dataclasses.replace(i, insider=insider) for i in field.insiders)
    )
    sim = dataclasses.replace(field, insiders=turned).build_simulation(
        track_data=track_data, mesh=mesh(MESH_ROOT_SEED, mac_seed), timing=timing
    )
    streams = [
        sim.stream(
            a,
            b,
            rate_hz=RATE_HZ,
            start_s=STREAM_START_S,
            duration_s=until_s - STREAM_START_S,
        )
        for a, b in flows
    ]
    return sim, captured, flows, streams


def run_episode(
    seed: int, insiders: int, arm: str, *, mac_seed: int = 0, window: Window = EARLY
) -> Episode:
    """Run `seed`'s field with its `insiders` busiest relays behaving as
    `ARMS[arm]` from `ONSET_S`, on the OGM schedule `mac_seed` draws, and
    measure the packets sent in `window`. Raises `RuntimeError` if a flow has
    no route at the onset."""
    end_s = window.to_s + 1.0
    sim, captured, flows, streams = build_field(
        seed, insiders, arm, mac_seed=mac_seed, until_s=end_s
    )
    decisions: list[Decision] = []

    def sample() -> None:
        if sim.env.now <= window.to_s * 1000.0:
            decisions.extend(decide(sim, flows, frozenset(captured)))

    sim.every(1.0 / RATE_HZ, sample, start_s=window.from_s)
    sim.run(until_s=ONSET_S, sample_interval_ms=1000)
    require_routes(sim.has_route, flows, seed)
    sim.run(until_s=end_s, sample_interval_ms=1000)

    ratios = [s.delivery_ratio(*window) for s in streams]
    return Episode(
        seed=seed,
        arm=arm,
        captured=captured,
        flows=flows,
        delivered=statistics.fmean(r for r in ratios if r is not None),
        decisions=tuple(decisions),
    )


def decide(
    sim: Simulation,
    flows: Sequence[tuple[str, str]],
    captured: frozenset[str],
) -> list[Decision]:
    """What each flow's source would do now. A flow with no route is left out:
    the factor only reorders paths."""
    names = {bytes(sim.mac(n).bytes): n for n in sim.node_names}
    next_hop: dict[str, dict[str, str]] = {}
    paths: dict[str, dict[str, list[Candidate]]] = {}
    for node in sim.node_names:
        driver = sim.driver(node)
        for record in driver.originator_table():
            dest = names[bytes(record.originator.bytes)]
            if record.best_next_hop is not None:
                hop = names[bytes(record.best_next_hop.bytes)]
                next_hop.setdefault(dest, {})[node] = hop
            paths.setdefault(dest, {})[node] = [
                Candidate(names[bytes(p.neighbor.bytes)], p.last_tq)
                for p in record.paths
                if driver.proof_current(p.neighbor)
            ]

    insiders = {n: i for n in captured if (i := sim.insider(n)) is not None}

    def worth(route: tuple[str, ...] | None) -> float:
        if route is None:
            return 0.0
        channel = math.prod(
            sim.average_delivery(a, b) for a, b in itertools.pairwise(route)
        )
        return channel * passed([insiders[n] for n in route if n in insiders])

    out = []
    for src, dest in flows:
        in_use = next_hop.get(dest, {}).get(src)
        if in_use is None:
            continue
        judged = {
            names[bytes(hop.bytes)]: (ratio, frames)
            for to, hop, ratio, frames in sim.driver(src).delivery_ratios()
            if to == sim.mac(dest) and ratio is not None
        }
        ratios = {
            "ratio": {hop: ratio for hop, (ratio, _) in judged.items()},
            "failing": {
                hop: ratio
                for hop, (ratio, frames) in judged.items()
                if ratio < ALARM_BELOW and frames >= ALARM_MIN_JUDGED
            },
        }
        candidates = paths[dest][src]
        routes = {
            hop: walk(src, hop, dest, next_hop[dest], paths[dest])
            for hop in {in_use, *(p.hop for p in candidates)}
        }
        picks = {}
        for rule in RULES:
            hop = choose(candidates, in_use, ratios[rule])
            picks[rule] = Pick(
                moved=hop != in_use,
                worth=worth(routes[hop]),
                to_captured=bool(captured & set(routes[hop] or ())),
                lost_way=routes[hop] is None,
            )
        out.append(
            Decision(
                in_use=worth(routes[in_use]),
                from_captured=bool(captured & set(routes[in_use] or ())),
                best=max(worth(route) for route in routes.values()),
                picks=picks,
            )
        )
    return out


@dataclasses.dataclass(frozen=True)
class Row:
    """One rule in one arm at one count, averaged over its episodes. Shares are
    of the packets sent."""

    delivered: float
    """What arrived, measured."""
    in_use: float
    """What the routes in use were expected to deliver."""
    with_factor: float
    """What the rule's routes would be expected to."""
    best: float
    """What the best hop in each source's record would be expected to."""
    moved: float
    """Packets the rule would send another way."""
    escaped: float
    """Moved off a captured radio, to a route that arrives past none."""
    to_captured: float
    """Moved from a route past no captured radio onto one that crosses one."""
    lost_way: float
    """Moved onto a route that loops or ends early."""


def _share(episode: Episode, of: Callable[[Decision], float]) -> float:
    return statistics.fmean(of(d) for d in episode.decisions)


def summarise(episodes: Sequence[Episode], rule: str) -> Row:
    """The `Row` of `rule` over `episodes`, each field counting once."""

    def mean(of: Callable[[Decision], float]) -> float:
        return statistics.fmean(_share(e, of) for e in episodes)

    def moves(of: Callable[[Decision, Pick], bool]) -> float:
        return mean(lambda d: d.picks[rule].moved and of(d, d.picks[rule]))

    return Row(
        delivered=statistics.fmean(e.delivered for e in episodes),
        in_use=mean(lambda d: d.in_use),
        with_factor=mean(lambda d: d.picks[rule].worth),
        best=mean(lambda d: d.best),
        moved=moves(lambda d, p: True),
        escaped=moves(
            lambda d, p: d.from_captured and not p.to_captured and not p.lost_way
        ),
        to_captured=moves(lambda d, p: p.to_captured and not d.from_captured),
        lost_way=moves(lambda d, p: p.lost_way),
    )


def gain_interval(
    episodes: Sequence[Episode],
    rule: str,
    *,
    over: str | None = None,
    draws: int = 10_000,
) -> tuple[float, float]:
    """A 95% bootstrap interval, over fields, of the mean of `rule`'s
    `with_factor` minus that of the rule `over`, or minus `in_use` without one.
    A field run on several schedules is resampled whole."""

    def base(d: Decision) -> float:
        return d.in_use if over is None else d.picks[over].worth

    by_seed: dict[int, list[float]] = {}
    for e in episodes:
        gain = _share(e, lambda d: d.picks[rule].worth - base(d))
        by_seed.setdefault(e.seed, []).append(gain)
    gains = [statistics.fmean(g) for g in by_seed.values()]
    rng = Random(0)
    means = sorted(
        statistics.fmean(rng.choices(gains, k=len(gains))) for _ in range(draws)
    )
    return means[int(0.025 * draws)], means[int(0.975 * draws)]


def _run_cell(
    cell: tuple[int, str, int], mac_offset: int, window: Window
) -> list[Episode]:
    insiders, arm, seed = cell
    mac_seed = seed + mac_offset
    return [run_episode(seed, insiders, arm, mac_seed=mac_seed, window=window)]


def main(argv: Sequence[str] | None = None) -> None:
    parser = arguments(__doc__, seeds=len(SEEDS), export=False)
    parser.add_argument(
        "--late", action="store_true", help="run to 240 s and measure from 89 s"
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    cells = [(k, arm) for k in COUNTS for arm in ARMS]
    episodes, _ = run_over(
        functools.partial(
            _run_cell,
            mac_offset=args.mac_offset,
            window=LATE if args.late else EARLY,
        ),
        [(*cell, seed) for cell in cells for seed in range(args.seeds)],
        jobs=args.jobs,
    )
    each = iter(episodes)
    print("Shadow sweep — next hops ranked by TQ times delivery ratio, not applied")
    fields = [f.name for f in dataclasses.fields(Row)]
    print("  captured | arm | rule | " + " | ".join(fields) + " | gain (95%)")
    for k, arm in cells:
        ran = [next(each) for _ in range(args.seeds)]
        for rule in RULES:
            row = dataclasses.astuple(summarise(ran, rule))
            low, high = gain_interval(ran, rule)
            print(
                f"  {k} | {arm} | {rule} | "
                + " | ".join(f"{v:.3f}" for v in row)
                + f" | [{low:+.3f}, {high:+.3f}]"
            )
        ratio, failing = (summarise(ran, rule).with_factor for rule in RULES)
        low, high = gain_interval(ran, "failing", over="ratio")
        print(
            f"  {k} | {arm} | failing over ratio | {failing - ratio:+.3f}"
            f" | [{low:+.3f}, {high:+.3f}]"
        )


if __name__ == "__main__":
    main()
