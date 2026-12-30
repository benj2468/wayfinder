"""A whole field drawn from one seed: how many radios, where they stand,
which of them move and how fast, and what the radio channel is like.

Every other scenario fixes its topology and lets the seed vary only the
channel's per-frame draws. That is right for a scenario that asks one question
of one geometry, and wrong for a dataset: `wayfinder-ml generate --episodes 50`
over a fixed scenario is fifty samples of one topology, and a model trained on
it learns that topology (`ml/README.md`, "Scenario randomization"). Here the
seed draws the geometry too, so fifty episodes are fifty fields.

`draw_field(seed, ranges)` returns a `FieldDraw`: the concrete values drawn,
inspectable and comparable before anything runs, and `build_simulation()` to
turn them into a `Simulation`. The same seed always draws the same field, and
also seeds that `Simulation`, so an episode is reproducible from its seed
alone.

**Connected at the start.** Uniformly scattered radios often fall into two
groups that cannot hear each other. Rows from such a field have no true next
hop for half the destinations, which teaches nothing. The draw therefore
re-places the radios (keeping the node count, mobility mix and channel it drew)
until every radio reaches every other at t = 0 over links whose noiseless
delivery probability is at least one half. It gives up with `ValueError` after
`MAX_PLACEMENTS` tries, because a range that can never connect should fail
loudly rather than spin. Mobile radios may still drive out of reach later;
that is mobility, and it is kept.

**Attackers, when asked for.** `draw_field(seed, attack=AttackRanges())` also
captures some radios and makes each misbehave at forwarding (`insider.py`):
which radios, which behaviour, how hard and from when. The attack is drawn
from its own stream of the seed, after the field, so an attacked draw has
exactly the radios, routes and channel of the clean draw for the same seed.
An episode with and without its attacker is then a paired comparison: what
differs is the attack's doing, not the geometry's. By default radios are
captured uniformly at random, so an insider often sits at a leaf where little
traffic crosses it; that is a fact about random capture, and the dataset keeps
it. `AttackRanges(placement="central")` instead captures the radios that
`relay_load` says carry the most start-time routes: the attacker who knows
where to strike. Both placements draw the same behaviours and parameters for
a seed, so they too pair episode for episode.

**Traffic, when asked for.** `draw_field(seed, traffic=TrafficRanges())` also
starts a few data streams between honest radios. Without them an insider that
only withholds data (a selective forwarder, a grayhole) has nothing to
withhold, and its mesh stays bit for bit its honest twin's
(`ml/src/wayfinder_ml/insider_twin.py`). So the streams are drawn among the
pairs whose best start-time path relays through an insider
(`best_path_relays`), and only when no pair's does, among all honest pairs.
Traffic comes from a third stream of the seed, after the field and the attack,
so it moves neither; and since the pairs depend on where the insiders sit, an
attacked field's honest twin is that draw with its insiders removed
(`dataclasses.replace(draw, insiders=())`), not the clean draw with traffic.

**Lasting fades, when asked for.** `draw_field(seed, fading=FadingRanges())`
also draws how the place fades (`fading.py`): shadows that stay where they are
and echoes that change with movement. Without them a link's signal wobbles
independently from frame to frame, so its last frame says nothing of its next
beyond its distance, and a model trained there has nothing to learn from a
link's history. The settings come from a fourth stream of the seed, so the
field keeps its radios, side and channel. Its placement can differ, because
the start must connect through the shadows too.

**What is not drawn here:** terrain and a contended medium. Each is a separate
parameter family with its own validity conditions, and is left for a later
change.
"""

from __future__ import annotations

import dataclasses
import heapq
import math
from collections.abc import Collection
from random import Random

from .channel import FreeSpacePathLoss
from .fading import Faded, Fading
from .insider import Insider
from .mobility import Mobility, Static, Vec3, Waypoints
from .node import DEFAULT_TRICKLE, Node
from .scenario import MacSeed, Simulation
from .security import Credential, Mesh
from .topology import shared_lan

ANTENNA_HEIGHT_M = 2.0
"""Every radio's height: a hand-held or vehicle-mounted antenna. Height only
matters to the free-space model through distance, so drawing it would add a
dimension that changes nothing but the spread of ranges."""

ROUTE_POINTS = 3
"""Waypoints a mobile radio visits after its start, before it turns back."""

MAX_PLACEMENTS = 1000
"""How many placements the draw tries before calling a range unconnectable.
Each try is one O(n²) distance check, so this costs milliseconds."""

CONNECTED_DELIVERY = 0.5
"""A link counts towards start-time connectivity at or above this noiseless
delivery probability: the midpoint of the radio's waterfall."""


HOP_PENALTY = 10 / 255
"""What BATMAN docks for each hop an OGM crosses: it subtracts 10 from the
0-255 TQ (`libs/batman/src/engine.rs`). `relay_load` charges it as the factor
`1 - 10/255`, which matches the subtraction at full TQ and keeps path costs
additive; either way an extra hop is never free."""

PLACEMENTS = ("uniform", "central")
"""Where an attack's insiders sit: drawn uniformly among the radios, or on
the radios with the most `relay_load` at the start."""


@dataclasses.dataclass(frozen=True)
class FieldRanges:
    """The closed interval each field parameter is drawn from, uniformly.
    Pin a parameter by giving it an equal low and high.

    The defaults describe a small tactical field: 6 to 24 radios, walking to
    driving speed, on a 2.4 GHz radio of 14 to 24 dBm (the usable range at
    the waterfall's midpoint is then about 0.5 to 1.6 km) across a square of
    0.4 to 1.5 km. They are chosen so that most draws connect within a few
    placements, not to match a particular deployment.

    Most default fields are shallow. Over seeds 0-199 the start-time hop
    diameter (over `CONNECTED_DELIVERY` links) is 1 in 92 fields, 2 in 73,
    3 in 21, 4 in 13 and 5 in 1, and 86% of radio pairs are direct links.
    A single-hop field still offers routing choices, since a relay can beat a
    marginal direct link, but for deeper fields lower `tx_power_dbm` or raise
    `side_m`.
    """

    nodes: tuple[int, int] = (6, 24)
    side_m: tuple[float, float] = (400.0, 1500.0)
    """Side of the square field the radios are scattered over."""
    mobile_fraction: tuple[float, float] = (0.0, 0.5)
    """Share of the radios that move. The count is rounded to the nearest
    whole radio."""
    speed_m_s: tuple[float, float] = (1.0, 15.0)
    """A mobile radio's constant speed: walking pace to a slow vehicle."""
    tx_power_dbm: tuple[float, float] = (14.0, 24.0)
    noise_sigma_db: tuple[float, float] = (0.5, 4.0)
    """Per-frame RSSI jitter: how far a link's quality wanders around its
    distance-determined mean."""
    delivery_steepness: tuple[float, float] = (0.15, 0.6)
    """Width of the RSSI-to-delivery waterfall, in 1/dB. Low is a gradual
    grey zone where many links half-work; high is a sharp edge."""

    def __post_init__(self) -> None:
        for field in dataclasses.fields(self):
            lo, hi = getattr(self, field.name)
            if lo > hi:
                raise ValueError(f"{field.name}={lo, hi}: low is above high")
        if self.nodes[0] < 2:
            raise ValueError(f"nodes={self.nodes}: a field needs at least 2 radios")
        if self.side_m[0] <= 0:
            raise ValueError(f"side_m={self.side_m}: the field must have an area")
        if not (0.0 <= self.mobile_fraction[0] and self.mobile_fraction[1] <= 1.0):
            raise ValueError(f"mobile_fraction={self.mobile_fraction} is not in [0, 1]")
        if self.speed_m_s[0] <= 0:
            raise ValueError(f"speed_m_s={self.speed_m_s}: a mobile radio must move")


@dataclasses.dataclass(frozen=True)
class FadingRanges:
    """The interval each `Fading` setting of a faded field is drawn from,
    uniformly. Pin one by giving it an equal low and high.

    The defaults span `fading.PRESETS`: open road to blocked street. They
    leave `FieldRanges.noise_sigma_db` alone, whose upper end (4 dB) stood in
    for fading before this existed; `noise_sigma_db=(0.5, 1.5)` avoids counting
    it twice."""

    shadow_sigma_db: tuple[float, float] = (3.0, 7.0)
    shadow_distance_m: tuple[float, float] = (4.0, 35.0)
    rician_k_db: tuple[float, float] = (-10.0, 10.0)
    """From next to no direct path (as good as Rayleigh) to a clear one."""
    scatter_speed_m_s: tuple[float, float] = (0.02, 0.5)

    def __post_init__(self) -> None:
        for field in dataclasses.fields(self):
            lo, hi = getattr(self, field.name)
            if lo > hi:
                raise ValueError(f"{field.name}={lo, hi}: low is above high")
        # `Fading` knows what each setting may be.
        Fading(**{f.name: getattr(self, f.name)[0] for f in dataclasses.fields(self)})


BEHAVIOURS = ("selective_forwarding", "grayhole", "blackhole", "delaying")
"""The insider behaviours an attack draws from, named after the `Insider`
constructors that build them. A wormhole needs two colluding radios and a
tunnel (`wormhole.py`), not a forwarding filter, so it is not one of them."""


@dataclasses.dataclass(frozen=True)
class AttackRanges:
    """What an attack on a drawn field is drawn from, uniformly. Pin a
    parameter by giving it an equal low and high, or a single behaviour.

    The defaults capture one radio, from the start, with any behaviour: the
    smallest attack, so a dataset of them asks whether one bad relay is
    visible at all before asking about collusion."""

    insiders: tuple[int, int] = (1, 1)
    """How many radios are captured. The draw refuses a field that would be
    left with fewer than two honest radios to carry traffic between."""
    behaviours: tuple[str, ...] = BEHAVIOURS
    """Each insider's behaviour is one of these, chosen independently."""
    drop_fraction: tuple[float, float] = (0.2, 0.8)
    """A grayhole's share of data frames dropped. Above 0.8 it is all but a
    selective forwarder; below 0.2 it is hard to tell from a poor link."""
    delay_ms: tuple[float, float] = (50.0, 2000.0)
    """How long a delaying insider holds each data frame."""
    onset_s: tuple[float, float] = (0.0, 0.0)
    """When each insider starts misbehaving. Later than convergence lets a
    model see the same relay before and after it turns."""
    placement: str = "uniform"
    """Which radios are captured, one of `PLACEMENTS`. `"central"` takes the
    radios with the highest `relay_load` at t = 0, ties to the lower index,
    so it is a function of the field alone; the seed still draws how many,
    and each one's behaviour.

    Over seeds 0-199 of the default `FieldRanges` with one insider, a
    uniform insider lies on a mean 8.4% (median 2.7%) of the ordered radio
    pairs' best start-time paths, and 82 of the 200 lie on none. A central
    one lies on a mean 24.7% (median 25.3%); 5 of the 200 fields have no
    relaying to take, because every best path there is a direct link."""

    def __post_init__(self) -> None:
        for name in ("insiders", "drop_fraction", "delay_ms", "onset_s"):
            lo, hi = getattr(self, name)
            if lo > hi:
                raise ValueError(f"{name}={lo, hi}: low is above high")
        if self.insiders[0] < 0:
            raise ValueError(f"insiders={self.insiders} is negative")
        if not self.behaviours:
            raise ValueError("behaviours=(): an attack needs a behaviour to draw")
        unknown = set(self.behaviours) - set(BEHAVIOURS)
        if unknown:
            raise ValueError(
                f"behaviours={self.behaviours}: {sorted(unknown)} not in {BEHAVIOURS}"
            )
        if not (0.0 < self.drop_fraction[0] and self.drop_fraction[1] <= 1.0):
            raise ValueError(f"drop_fraction={self.drop_fraction} is not in (0, 1]")
        if self.delay_ms[0] <= 0.0:
            raise ValueError(f"delay_ms={self.delay_ms}: a delay must hold a frame")
        if self.onset_s[0] < 0.0:
            raise ValueError(f"onset_s={self.onset_s} starts before the episode")
        if self.placement not in PLACEMENTS:
            raise ValueError(f"placement={self.placement!r} not in {PLACEMENTS}")


@dataclasses.dataclass(frozen=True)
class TrafficRanges:
    """What a field's data streams are drawn from, uniformly. Pin a
    parameter by giving it an equal low and high.

    The defaults start one to three streams of 1 to 5 packets a second at
    10 s, once a default field's routes have settled, and keep them going
    for an hour, longer than any episode run on these fields, so a stream
    lasts to the episode's end."""

    streams: tuple[int, int] = (1, 3)
    """How many streams, each between a distinct ordered pair of honest
    radios. Fewer are drawn when fewer candidate pairs exist."""
    rate_hz: tuple[float, float] = (1.0, 5.0)
    """Packets a second, each stream's own."""
    start_s: tuple[float, float] = (10.0, 10.0)
    """When each stream sends its first packet."""
    duration_s: tuple[float, float] = (3600.0, 3600.0)
    """How long each stream keeps sending."""

    def __post_init__(self) -> None:
        for field in dataclasses.fields(self):
            lo, hi = getattr(self, field.name)
            if lo > hi:
                raise ValueError(f"{field.name}={lo, hi}: low is above high")
        if self.streams[0] < 1:
            raise ValueError(f"streams={self.streams}: draw at least one stream")
        if self.rate_hz[0] <= 0.0:
            raise ValueError(f"rate_hz={self.rate_hz}: a stream must send")
        if self.start_s[0] < 0.0:
            raise ValueError(f"start_s={self.start_s} starts before the episode")
        if self.duration_s[0] <= 0.0:
            raise ValueError(f"duration_s={self.duration_s}: a stream must last")


@dataclasses.dataclass(frozen=True)
class StreamDraw:
    """One data stream on a drawn field (`Simulation.stream`'s arguments)."""

    src: str
    dst: str
    rate_hz: float
    start_s: float
    duration_s: float
    crosses: tuple[str, ...]
    """The insiders some best start-time path from `src` to `dst` relays
    through, in `names` order: the ones this stream gives data to withhold.
    Empty when the field has no pair to cross. Where routes go once noise
    and mobility act on them is the run's business, so a stream may in fact
    route around them, or into one it does not name."""


@dataclasses.dataclass(frozen=True)
class InsiderDraw:
    """One captured radio and what it does."""

    node: str
    behaviour: str
    """Which of `BEHAVIOURS` `insider` was built as: the label a detector is
    trained against."""
    insider: Insider
    at_s: float
    """When it starts misbehaving (`Simulation.misbehave`'s `at_s`)."""


@dataclasses.dataclass(frozen=True)
class FieldDraw:
    """One field: every value `draw_field` drew for one seed."""

    seed: int
    side_m: float
    names: tuple[str, ...]
    mobilities: tuple[Mobility, ...]
    """One per radio, in `names` order. A mobile radio's route starts at its
    placed position, so the start-time connectivity check covers it too."""
    radio: FreeSpacePathLoss | Faded
    """The one channel model every pair of radios shares: `Faded` if fading was
    drawn."""
    insiders: tuple[InsiderDraw, ...] = ()
    """The captured radios, in `names` order; empty unless an attack was
    drawn."""
    streams: tuple[StreamDraw, ...] = ()
    """The data streams started on the field; empty unless traffic was
    drawn."""

    @property
    def node_count(self) -> int:
        """How many radios the field has."""
        return len(self.names)

    @property
    def mobile_count(self) -> int:
        """How many of the radios move (any mobility other than `Static`)."""
        return sum(not isinstance(m, Static) for m in self.mobilities)

    def connected_at(self, t_s: float) -> bool:
        """Whether every radio reaches every other at `t_s` over links whose
        noiseless delivery probability is at least `CONNECTED_DELIVERY`."""
        return _connected([m.position(t_s) for m in self.mobilities], self.radio)

    def delivery_at(self, a: str, b: str, t_s: float) -> float:
        """The noiseless delivery probability of the link between radios `a`
        and `b` at `t_s`: with the per-frame noise left out, which is the map
        the field was drawn to be connected on. On a faded field its shadows
        count and its echoes are averaged over. For the share of frames that
        arrive, ask `average_delivery`."""
        pos = self._positions(t_s)
        return _delivery(pos[a], pos[b], self.radio)

    def average_delivery(self, a: str, b: str, t_s: float) -> float:
        """The share of frames the link between radios `a` and `b` delivers
        with both where they stand at `t_s`, per-frame noise included
        (`Simulation.average_delivery`, before there is a simulation)."""
        pos = self._positions(t_s)
        return self.radio.average_delivery(pos[a], pos[b])

    def reaches(
        self,
        src: str,
        dst: str,
        t_s: float,
        *,
        without: Collection[str] = (),
    ) -> bool:
        """Whether `src` reaches `dst` at `t_s` over links of at least
        `CONNECTED_DELIVERY` noiseless delivery, through any radios but those
        in `without`. The question a failure study asks before it kills a
        relay: is there any way around it?"""
        pos = self._positions(t_s)
        names = [n for n in self.names if n not in without]
        reached = {src}
        frontier = [src]
        while frontier:
            u = frontier.pop()
            for v in names:
                if v not in reached and _linked(pos[u], pos[v], self.radio):
                    reached.add(v)
                    frontier.append(v)
        return dst in reached

    def hop_diameter(self, t_s: float = 0.0) -> int | None:
        """The most hops any pair of radios needs at `t_s`, over links of at
        least `CONNECTED_DELIVERY` noiseless delivery: the longest of the
        shortest paths. `None` if some pair cannot reach each other at all;
        0 for a single radio. How deep a field is, which bounds how many
        advert rounds a route needs to cross it."""
        pos = [m.position(t_s) for m in self.mobilities]
        worst = 0
        for src in range(len(pos)):
            hops = {src: 0}
            frontier = [src]
            for u in frontier:
                for v in range(len(pos)):
                    if v not in hops and _linked(pos[u], pos[v], self.radio):
                        hops[v] = hops[u] + 1
                        frontier.append(v)
            if len(hops) < len(pos):
                return None
            worst = max(worst, *hops.values())
        return worst

    def _positions(self, t_s: float) -> dict[str, Vec3]:
        return {n: m.position(t_s) for n, m in zip(self.names, self.mobilities)}

    def build_simulation(
        self,
        *,
        trickle_ms: tuple[int, int] = DEFAULT_TRICKLE,
        keepalive_ms: int | None = None,
        delivery_seed: int | str | None = None,
        mac_seed: MacSeed = None,
        track_data: bool = False,
        mesh: Mesh | None = None,
        timing: str = "tick",
    ) -> Simulation:
        """A fresh `Simulation` of this field, seeded with the draw's seed,
        with each insider's misbehaviour and each stream already scheduled
        (the streams' `Flow`s are `Simulation.flows`, in `streams` order).
        Every radio sits
        on one uncontended shared segment. `trickle_ms` is every radio's
        `(i_min, i_max)` OGM schedule (`Node.trickle`). `keepalive_ms` gives every radio
        that keep-alive heartbeat (`Node.tx_keepalive_interval_ms`); the
        default sends none. `track_data` has every radio track whether its own
        traffic arrives (`Node.track_data`). `delivery_seed` re-rolls only the channel's
        per-frame draws (`Simulation`'s parameter of that name); left unset
        they come from the draw's seed. `mac_seed` draws the radios' OGM
        jitter (likewise `Simulation`'s); left unset, that too comes from the
        draw's seed. `mesh` signs the field: every radio, a captured one
        included, is enrolled in it. A signed radio's MAC comes from its key,
        so then the mesh's root draws the jitter and `mac_seed` does nothing.
        `timing` is when a radio puts a frame on the air (`Simulation`'s)."""
        nodes = [
            Node(
                n,
                mobility=m,
                trickle=trickle_ms,
                tx_keepalive_interval_ms=keepalive_ms,
                track_data=track_data,
                credential=Credential() if mesh else None,
            )
            for n, m in zip(self.names, self.mobilities)
        ]
        sim = Simulation(
            nodes,
            shared_lan(list(self.names), self.radio),
            seed=self.seed,
            mesh=mesh,
            delivery_seed=delivery_seed,
            mac_seed=mac_seed,
            timing=timing,
        )
        for i in self.insiders:
            sim.misbehave(i.node, i.insider, at_s=i.at_s)
        for st in self.streams:
            sim.stream(
                st.src,
                st.dst,
                rate_hz=st.rate_hz,
                start_s=st.start_s,
                duration_s=st.duration_s,
            )
        return sim


def draw_field(
    seed: int,
    ranges: FieldRanges | None = None,
    *,
    attack: AttackRanges | None = None,
    traffic: TrafficRanges | None = None,
    fading: FadingRanges | None = None,
) -> FieldDraw:
    """Draw one field from `seed`, an attack on it if `attack` is given,
    data streams across it if `traffic` is, and lasting fades if `fading` is.
    Deterministic: the same seed and
    ranges always give an equal `FieldDraw`, the field part depends on
    neither `attack` nor `traffic`, and the attack does not depend on
    `traffic`.

    Raises `ValueError` if no placement in `MAX_PLACEMENTS` tries connects,
    which means the ranges allow fields too sparse for their radio, or if the
    attack would leave fewer than two honest radios.
    """
    ranges = ranges or FieldRanges()
    rng = Random(seed)

    count = rng.randint(*ranges.nodes)
    side_m = rng.uniform(*ranges.side_m)
    mobile = round(rng.uniform(*ranges.mobile_fraction) * count)
    radio: FreeSpacePathLoss | Faded = FreeSpacePathLoss(
        tx_power_dbm=rng.uniform(*ranges.tx_power_dbm),
        noise_sigma_db=rng.uniform(*ranges.noise_sigma_db),
        delivery_steepness=rng.uniform(*ranges.delivery_steepness),
    )
    power_dbm = radio.tx_power_dbm
    if fading:
        radio = _draw_fading(seed, radio, fading)
    names = tuple(f"n{i}" for i in range(count))
    movers = frozenset(rng.sample(range(count), mobile))

    for _ in range(MAX_PLACEMENTS):
        starts = [_point(rng, side_m) for _ in names]
        if _connected(starts, radio):
            break
    else:
        raise ValueError(
            f"seed {seed}: no placement of {count} radios over a {side_m:.0f} m "
            f"square connected in {MAX_PLACEMENTS} tries at "
            f"{power_dbm:.1f} dBm; widen tx_power_dbm or shrink side_m"
        )

    mobilities: list[Mobility] = []
    for i, start in enumerate(starts):
        if i in movers:
            route = (start, *(_point(rng, side_m) for _ in range(ROUTE_POINTS)))
            speed = rng.uniform(*ranges.speed_m_s)
            mobilities.append(Waypoints(route, speed_m_s=speed, loop="pingpong"))
        else:
            mobilities.append(Static(start))

    insiders = _draw_insiders(seed, names, starts, radio, attack) if attack else ()
    return FieldDraw(
        seed=seed,
        side_m=side_m,
        names=names,
        mobilities=tuple(mobilities),
        radio=radio,
        insiders=insiders,
        streams=(
            _draw_streams(seed, names, starts, radio, insiders, traffic)
            if traffic
            else ()
        ),
    )


def _draw_fading(seed: int, radio: FreeSpacePathLoss, fading: FadingRanges) -> Faded:
    # Its own stream, so drawing fades never shifts the field's draws.
    rng = Random(f"{seed}/fading")
    drawn = {
        f.name: rng.uniform(*getattr(fading, f.name))
        for f in dataclasses.fields(fading)
    }
    return Faded(radio, Fading(**drawn), seed=seed)


def _draw_streams(
    seed: int,
    names: tuple[str, ...],
    starts: list[Vec3],
    radio: FreeSpacePathLoss | Faded,
    insiders: tuple[InsiderDraw, ...],
    traffic: TrafficRanges,
) -> tuple[StreamDraw, ...]:
    # Its own stream, so drawing traffic never shifts the field or the attack.
    rng = Random(f"{seed}/traffic")
    count = rng.randint(*traffic.streams)
    captured = {names.index(i.node) for i in insiders}
    honest = [i for i in range(len(names)) if i not in captured]
    pairs = [(s, d) for s in honest for d in honest if s != d]
    crosses = {
        (s, d): tuple(
            names[i] for i in sorted(best_path_relays(starts, radio, s, d) & captured)
        )
        for s, d in pairs
    }
    crossing = [p for p in pairs if crosses[p]]
    chosen = rng.sample(crossing or pairs, min(count, len(crossing or pairs)))
    return tuple(
        StreamDraw(
            src=names[s],
            dst=names[d],
            rate_hz=rng.uniform(*traffic.rate_hz),
            start_s=rng.uniform(*traffic.start_s),
            duration_s=rng.uniform(*traffic.duration_s),
            crosses=crosses[(s, d)],
        )
        for s, d in chosen
    )


def _draw_insiders(
    seed: int,
    names: tuple[str, ...],
    starts: list[Vec3],
    radio: FreeSpacePathLoss | Faded,
    attack: AttackRanges,
) -> tuple[InsiderDraw, ...]:
    # Its own stream, so drawing an attack never shifts the field's draws.
    rng = Random(f"{seed}/attack")
    count = rng.randint(*attack.insiders)
    if len(names) - count < 2:
        raise ValueError(
            f"seed {seed}: {count} insiders in a field of {len(names)} radios "
            "leaves fewer than two honest ones; lower insiders or raise nodes"
        )
    # Drawn whatever the placement, so the behaviours below come from the
    # same point in the stream and a central attack pairs with a uniform one.
    captured = sorted(rng.sample(range(len(names)), count))
    if attack.placement == "central":
        load = relay_load(starts, radio)
        busiest = sorted(range(len(names)), key=lambda i: (-load[i], i))
        captured = sorted(busiest[:count])
    draws = []
    for i in captured:
        behaviour = rng.choice(attack.behaviours)
        if behaviour == "grayhole":
            insider = Insider.grayhole(rng.uniform(*attack.drop_fraction))
        elif behaviour == "delaying":
            insider = Insider.delaying(rng.uniform(*attack.delay_ms))
        else:
            insider = getattr(Insider, behaviour)()
        at_s = rng.uniform(*attack.onset_s)
        draws.append(InsiderDraw(names[i], behaviour, insider, at_s))
    return tuple(draws)


def relay_load(
    points: list[Vec3], radio: FreeSpacePathLoss | Faded, *, towards: int | None = None
) -> list[float]:
    """How many radio pairs route through each point: its betweenness
    centrality over the best paths between every ordered pair, a pair with
    several equal best paths splitting its one unit among them.

    With `towards`, only the pairs that end at that point count: one flow
    from every other radio to it, which is the load that matters when all
    traffic goes to one gateway. A path's cost is the same in both
    directions, so this is the same sum taken from that one source.

    A path's cost follows BATMAN's TQ, which multiplies the quality of each
    hop and docks `HOP_PENALTY` per hop: a link costs
    `-ln(p² · (1 - HOP_PENALTY))`, with `p` its noiseless delivery
    probability squared because TQ needs the OGM out and its echo back. Only
    links at or above `CONNECTED_DELIVERY` count, as in the connectivity
    check. The noiseless mean is what the field looks like to a planner with
    a map; per-frame noise and mobility move real routes off it, so this
    ranks where traffic is likely to go, not where it will."""
    n = len(points)
    cost = _costs(points, radio)
    load = [0.0] * n
    for s in range(n) if towards is None else (towards,):
        # Brandes (2001): Dijkstra from s, then accumulate dependencies.
        paths, preds, order = _shortest_paths(cost, s)
        share = [0.0] * n
        for w in reversed(order):
            for u in preds[w]:
                share[u] += paths[u] / paths[w] * (1.0 + share[w])
            if w != s:
                load[w] += share[w]
    return load


def best_path_relays(
    points: list[Vec3], radio: FreeSpacePathLoss | Faded, src: int, dst: int
) -> frozenset[int]:
    """The points that relay some best path from `src` to `dst`, under
    `relay_load`'s path cost: every point strictly between the ends on any
    of the equal best paths. Empty for a direct link, and for a pair with no
    path at all."""
    _, preds, _ = _shortest_paths(_costs(points, radio), src)
    relays: set[int] = set()
    frontier = list(preds[dst])
    while frontier:
        u = frontier.pop()
        if u != src and u not in relays:
            relays.add(u)
            frontier.extend(preds[u])
    return frozenset(relays)


def _costs(points: list[Vec3], radio: FreeSpacePathLoss | Faded) -> list[list[float]]:
    """`relay_load`'s link cost between every pair of points, `inf` where
    the link is below `CONNECTED_DELIVERY`."""
    n = len(points)
    cost = [[math.inf] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1, n):
            p = _delivery(points[i], points[j], radio)
            if p >= CONNECTED_DELIVERY:
                cost[i][j] = cost[j][i] = -math.log(p * p * (1.0 - HOP_PENALTY))
    return cost


def _shortest_paths(
    cost: list[list[float]], s: int
) -> tuple[list[int], list[list[int]], list[int]]:
    """Dijkstra from `s`, keeping every equal best path: how many best paths
    reach each point, each point's predecessors on them, and the points in
    the order they were settled."""
    n = len(cost)
    dist = [math.inf] * n
    paths = [0] * n
    preds: list[list[int]] = [[] for _ in range(n)]
    dist[s], paths[s] = 0.0, 1
    order: list[int] = []
    heap = [(0.0, s)]
    done = [False] * n
    while heap:
        d, u = heapq.heappop(heap)
        if done[u]:
            continue
        done[u] = True
        order.append(u)
        for v in range(n):
            alt = d + cost[u][v]
            if alt == math.inf or done[v]:
                continue
            if math.isclose(alt, dist[v], rel_tol=1e-9):
                paths[v] += paths[u]
                preds[v].append(u)
            elif alt < dist[v]:
                dist[v], paths[v], preds[v] = alt, paths[u], [u]
                heapq.heappush(heap, (alt, v))
    return paths, preds, order


def _point(rng: Random, side_m: float) -> Vec3:
    return Vec3(rng.uniform(0.0, side_m), rng.uniform(0.0, side_m), ANTENNA_HEIGHT_M)


def _delivery(a: Vec3, b: Vec3, radio: FreeSpacePathLoss | Faded) -> float:
    """A link's noiseless delivery probability: at its mean RSSI, or averaged
    over its multipath if it has any."""
    if isinstance(radio, Faded):
        return radio.noiseless_delivery(a, b)
    return radio.delivery_probability(radio.mean_rssi_dbm(a.distance_to(b)))


def _linked(a: Vec3, b: Vec3, radio: FreeSpacePathLoss | Faded) -> bool:
    return _delivery(a, b, radio) >= CONNECTED_DELIVERY


def _connected(points: list[Vec3], radio: FreeSpacePathLoss | Faded) -> bool:
    """Whether the graph of `_linked` pairs spans every point."""
    reached = {0}
    frontier = [0]
    while frontier:
        i = frontier.pop()
        for j in range(len(points)):
            if j not in reached and _linked(points[i], points[j], radio):
                reached.add(j)
                frontier.append(j)
    return len(reached) == len(points)
