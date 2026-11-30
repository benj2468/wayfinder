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

**What is not drawn here:** terrain, a contended medium, and attacker
placement. Each is a separate parameter family with its own validity
conditions, and is left for a later change.
"""

from __future__ import annotations

import dataclasses
from random import Random

from .channel import FreeSpacePathLoss
from .mobility import Mobility, Static, Vec3, Waypoints
from .node import Node
from .scenario import Simulation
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
class FieldDraw:
    """One field: every value `draw_field` drew for one seed."""

    seed: int
    side_m: float
    names: tuple[str, ...]
    mobilities: tuple[Mobility, ...]
    """One per radio, in `names` order. A mobile radio's route starts at its
    placed position, so the start-time connectivity check covers it too."""
    radio: FreeSpacePathLoss
    """The one channel model every pair of radios shares."""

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

    def build_simulation(self) -> Simulation:
        """A fresh `Simulation` of this field, seeded with the draw's seed.
        Every radio sits on one uncontended shared segment."""
        nodes = [Node(n, mobility=m) for n, m in zip(self.names, self.mobilities)]
        return Simulation(
            nodes, shared_lan(list(self.names), self.radio), seed=self.seed
        )


def draw_field(seed: int, ranges: FieldRanges | None = None) -> FieldDraw:
    """Draw one field from `seed`. Deterministic: the same seed and ranges
    always give an equal `FieldDraw`.

    Raises `ValueError` if no placement in `MAX_PLACEMENTS` tries connects,
    which means the ranges allow fields too sparse for their radio.
    """
    ranges = ranges or FieldRanges()
    rng = Random(seed)

    count = rng.randint(*ranges.nodes)
    side_m = rng.uniform(*ranges.side_m)
    mobile = round(rng.uniform(*ranges.mobile_fraction) * count)
    radio = FreeSpacePathLoss(
        tx_power_dbm=rng.uniform(*ranges.tx_power_dbm),
        noise_sigma_db=rng.uniform(*ranges.noise_sigma_db),
        delivery_steepness=rng.uniform(*ranges.delivery_steepness),
    )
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
            f"{radio.tx_power_dbm:.1f} dBm; widen tx_power_dbm or shrink side_m"
        )

    mobilities: list[Mobility] = []
    for i, start in enumerate(starts):
        if i in movers:
            route = (start, *(_point(rng, side_m) for _ in range(ROUTE_POINTS)))
            speed = rng.uniform(*ranges.speed_m_s)
            mobilities.append(Waypoints(route, speed_m_s=speed, loop="pingpong"))
        else:
            mobilities.append(Static(start))

    return FieldDraw(
        seed=seed,
        side_m=side_m,
        names=names,
        mobilities=tuple(mobilities),
        radio=radio,
    )


def _point(rng: Random, side_m: float) -> Vec3:
    return Vec3(rng.uniform(0.0, side_m), rng.uniform(0.0, side_m), ANTENNA_HEIGHT_M)


def _linked(a: Vec3, b: Vec3, radio: FreeSpacePathLoss) -> bool:
    rssi = radio.tx_power_dbm + radio.rx_gain_dbi - radio.path_loss_db(a.distance_to(b))
    return radio.delivery_probability(rssi) >= CONNECTED_DELIVERY


def _connected(points: list[Vec3], radio: FreeSpacePathLoss) -> bool:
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
