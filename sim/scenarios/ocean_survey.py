"""Ocean survey: drones on Wi-Fi, small subs on sound, and a buoy between them.

A survey team maps a stretch of sea bed. Six battery-powered subs glide 60 m
down and send their readings up. Six drones overhead photograph the surface and
carry the team's network out from shore. Radio does not go under water and
sound does not leave it, so something has to float on the boundary: a buoy with
a Linux computer, a Wi-Fi radio above the waterline and an acoustic modem below
it::

    base ))) drone ))) drone ))) buoy-1  buoy-2      Wi-Fi, 6 Mb/s
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~|~~~~~~~|~~~~~~
                 sub ))) sub )))  modem   modem      sound, 10 kb/s, 1.5 km/s
                      sub )))  sub )))

**The question.** Above and below water could be one Wayfinder mesh, with the
buoy as a node that has both radios. Or they can be two small meshes, with the
buoy's Linux forwarding IP packets between a node in each (design 65,
`wayfinder_sim.gateway`). What does each cost the slow side, how much gets
through, and what happens when the buoy sinks?

Four layouts run on the same water, radios and seeds:

- `one mesh`: both buoys carry both radios in one mesh, so every drone's
  adverts also cross the water;
- `one mesh, slow`: the same, with every node advertising as rarely as the
  subs do, which is what sparing the water costs a single mesh;
- `joined, one buoy`: two meshes and a single gateway;
- `joined, two buoys`: the same with a second gateway standing by.

Each sub sends a 64-byte reading to the base every minute, and the base sends
each sub an instruction every five. At `FAIL_AT_S` buoy-1 loses power for good.
Delivery is measured before and after.

**What it is not.** The acoustic link is a model (`wayfinder_sim.acoustic`
lists what it leaves out, echoes above all), and Wayfinder has no driver for an
acoustic modem, so this shows how the routing copes with such a link and not a
system to deploy today. The bit rate is below the 13.9 kb/s a modem of this
class advertises, and the preamble is a guess.

Run (about four minutes on four cores):
`uv run --group sim python sim/scenarios/ocean_survey.py [--seeds N]
[--mac-offset N] [--jobs N]`
"""

from __future__ import annotations

import functools
from collections.abc import Sequence
from dataclasses import dataclass
from random import Random
from statistics import fmean, median

from wayfinder_sim.acoustic import AcousticChannel
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.gateway import Gateway, JoinedMeshes
from wayfinder_sim.link import Link
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Mobility, Orbit, Static, Vec3, Waypoints
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import MacSeed, Simulation
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.traffic import Flow

ONE_MESH = "one mesh"
SLOW_MESH = "one mesh, slow"
ONE_BUOY = "joined, one buoy"
TWO_BUOYS = "joined, two buoys"
LAYOUTS = (ONE_MESH, SLOW_MESH, ONE_BUOY, TWO_BUOYS)

BASE = "base"
DRONES = tuple(f"drone-{i}" for i in range(1, 7))
SUBS = tuple(f"sub-{i}" for i in range(1, 7))
SUB_STARTS = (
    (4700.0, 0.0),
    (5200.0, 1500.0),
    (6000.0, -900.0),
    (6800.0, 900.0),
    (7600.0, -300.0),
    (8600.0, 600.0),
)
"""Where the subs' survey lines start: the first is 1 km beyond the buoys, the
last 5 km. Their modems reach about 3.5 km."""
BUOYS = {"buoy-1": Vec3(3600.0, 0.0, 1.0), "buoy-2": Vec3(3900.0, 300.0, 1.0)}

AIR_TRICKLE = (1000, 10_000)
SEA_TRICKLE = (30_000, 300_000)
"""Adverts under water at most every five minutes: a frame holds the channel
for a tenth of a second there, and the subs move at walking pace."""

SENSOR_PERIOD_S = 60.0
COMMAND_PERIOD_S = 290.0
"""Not a multiple of `SENSOR_PERIOD_S`, or an instruction that met a reading
once would meet one every time."""
TRAFFIC_FROM_S = 900.0
"""Fifteen minutes for the slow side to find its routes."""
FAIL_AT_S = 2700.0
END_S = 4500.0

DRIFT_M = 200.0
"""How far each sub's start is moved at random along each axis, by the seed."""


def build_air() -> tuple[FreeSpacePathLoss, Medium]:
    """The drones' radio: Wi-Fi at 6 Mb/s that reaches 1.2 km."""
    channel = FreeSpacePathLoss(
        tx_power_dbm=24.0, max_range_m=1200.0, delivery_steepness=1.0
    )
    return channel, Medium(FixedRate(6e6, overhead_bytes=30), csma=WIFI_6M)


def build_sea() -> tuple[AcousticChannel, Medium]:
    """The subs' modem: 10 kb/s behind a 48 ms preamble, with no listening
    before talking, which would hear only what was sent seconds ago."""
    return AcousticChannel(), Medium(FixedRate(10_000.0, overhead_bytes=60))


def paths(seed: int) -> dict[str, Mobility]:
    """Where everything is. The drones circle on station in a line from the
    base out to the buoys, and the subs run survey lines beyond them, the
    farthest out of the buoys' earshot, so that others must relay it."""
    rng = Random(f"{seed}:ocean")
    places: dict[str, Mobility] = {BASE: Static(Vec3(0.0, 0.0, 5.0))}
    for i, drone in enumerate(DRONES):
        places[drone] = Orbit(
            Vec3((i + 1) * 600.0, 0.0, 0.0),
            radius_m=100.0,
            altitude_m=80.0,
            period_s=60.0,
            phase_s=rng.uniform(0.0, 60.0),
        )
    for sub, (x, y) in zip(SUBS, SUB_STARTS, strict=True):
        x += rng.uniform(-DRIFT_M, DRIFT_M)
        y += rng.uniform(-DRIFT_M, DRIFT_M)
        places[sub] = Waypoints(
            (Vec3(x, y, -60.0), Vec3(x, y + 500.0, -60.0)), speed_m_s=0.5
        )
    return places


def build(
    layout: str, seed: int, *, mac_seed: MacSeed = None
) -> tuple[Simulation, JoinedMeshes]:
    """One of `LAYOUTS` on `seed`'s water. A buoy is one node with two radios
    in the single mesh, and two nodes on one computer in the joined ones."""
    air_radio, air_medium = build_air()
    sea_modem, sea_medium = build_sea()
    buoys = ("buoy-1",) if layout == ONE_BUOY else tuple(BUOYS)
    joined = layout in (ONE_BUOY, TWO_BUOYS)
    air_trickle = SEA_TRICKLE if layout == SLOW_MESH else AIR_TRICKLE
    air_side = {b: f"{b}.air" if joined else b for b in buoys}
    sea_side = {b: f"{b}.sea" if joined else b for b in buoys}
    places = paths(seed)
    for buoy in buoys:
        places[air_side[buoy]] = Static(BUOYS[buoy])
        places[sea_side[buoy]] = Static(BUOYS[buoy])
    air = (BASE, *DRONES, *air_side.values())
    sea = (*SUBS, *sea_side.values())
    sim = Simulation(
        [Node(name, mobility=at, trickle=air_trickle) for name, at in places.items()],
        [
            Link(air, air_radio, name="air", medium=air_medium, tx_delay_s=0.0),
            Link(
                sea,
                sea_modem,
                name="sea",
                medium=sea_medium,
                trickle=SEA_TRICKLE,
                tx_delay_s=0.0,
            ),
        ],
        seed=seed,
        timing="arrival",
        mac_seed=mac_seed,
    )
    if not joined:
        return sim, JoinedMeshes(sim, {"all": tuple(places)}, ())
    gateways = [Gateway(b, {"air": air_side[b], "sea": sea_side[b]}) for b in buoys]
    return sim, JoinedMeshes(sim, {"air": air, "sea": sea}, gateways)


@dataclass(frozen=True)
class Outcome:
    """One run. Every share is from 0 to 1."""

    layout: str
    seed: int
    readings_before: float
    """Share of the subs' readings that reached the base before the failure."""
    readings_after: float
    """The same for those sent from the failure on."""
    commands_before: float
    """Share of the base's instructions that reached their sub before it."""
    commands_after: float
    reading_s: float
    """Median time a reading took to arrive."""
    adverts_airtime: float
    """Share of the time one frame or another was being sent under water with
    no traffic, once the routes had settled. Over 1 means more was offered
    than one channel holds."""


def _share(flows: Sequence[Flow], start_s: float, end_s: float) -> float:
    ratios = [f.delivery_ratio(start_s, end_s) for f in flows]
    return fmean(r for r in ratios if r is not None)


def run_survey(layout: str, seed: int, *, mac_seed: MacSeed = None) -> Outcome:
    """Run `layout` on `seed`, sinking buoy-1 at `FAIL_AT_S`."""
    sim, network = build(layout, seed, mac_seed=mac_seed)
    span_s = END_S - TRAFFIC_FROM_S
    readings, commands = [], []
    rng = Random(f"{seed}:ocean traffic")
    for sub in SUBS:
        readings.append(
            network.stream(
                sub,
                BASE,
                rate_hz=1.0 / SENSOR_PERIOD_S,
                start_s=TRAFFIC_FROM_S + rng.random() * SENSOR_PERIOD_S,
                duration_s=span_s,
            )
        )
        commands.append(
            network.stream(
                BASE,
                sub,
                rate_hz=1.0 / COMMAND_PERIOD_S,
                start_s=TRAFFIC_FROM_S + rng.random() * COMMAND_PERIOD_S,
                duration_s=span_s,
            )
        )
    if layout in (ONE_MESH, SLOW_MESH):
        sim.fail_node("buoy-1", at_s=FAIL_AT_S)
    else:
        network.fail_gateway("buoy-1", at_s=FAIL_AT_S)

    sea = sim.links[1]

    def sea_airtime_s() -> float:
        return sum(sim.radio_stats(n, link="sea").tx_airtime_s for n in sea.endpoints)

    settled_s = TRAFFIC_FROM_S / 2
    sim.run(until_s=settled_s, sample_interval_ms=60_000)
    before_s = sea_airtime_s()
    sim.run(until_s=TRAFFIC_FROM_S, sample_interval_ms=60_000)
    adverts = (sea_airtime_s() - before_s) / (TRAFFIC_FROM_S - settled_s)
    # A minute past the last packets, for the ones still on their way.
    sim.run(until_s=END_S + 60.0, sample_interval_ms=60_000)
    return Outcome(
        layout=layout,
        seed=seed,
        readings_before=_share(readings, 0.0, FAIL_AT_S),
        readings_after=_share(readings, FAIL_AT_S, END_S),
        commands_before=_share(commands, 0.0, FAIL_AT_S),
        commands_after=_share(commands, FAIL_AT_S, END_S),
        reading_s=median(t for f in readings for t in f.latencies_s()),
        adverts_airtime=adverts,
    )


def _run_seed(seed: int, layout: str, mac_offset: int) -> list[Outcome]:
    return [run_survey(layout, seed, mac_seed=seed + mac_offset)]


def run_sweep(
    seeds: Sequence[int], *, mac_offset: int = 0, jobs: int = 1
) -> dict[str, list[Outcome]]:
    """Every layout on every seed, in seed order."""
    return {
        layout: run_over(
            functools.partial(_run_seed, layout=layout, mac_offset=mac_offset),
            seeds,
            jobs=jobs,
        )[0]
        for layout in LAYOUTS
    }


def main() -> None:
    args = arguments(__doc__, seeds=20, export=False).parse_args()
    runs = run_sweep(range(args.seeds), mac_offset=args.mac_offset, jobs=args.jobs)
    print(f"Ocean survey, mean of {args.seeds} seeds. buoy-1 dies half way.")
    print(f"{'':18}  readings to base   commands to subs    median   adverts'")
    print(f"{'':18}  before    after    before    after     reading  share of sea")
    for layout, outcomes in runs.items():

        def mean(field: str, of: Sequence[Outcome] = outcomes) -> float:
            return fmean(getattr(o, field) for o in of)

        print(
            f"{layout:18}  {mean('readings_before'):6.1%}   {mean('readings_after'):6.1%}"
            f"   {mean('commands_before'):6.1%}   {mean('commands_after'):6.1%}"
            f"   {mean('reading_s'):6.1f} s   {mean('adverts_airtime'):6.1%}"
        )


if __name__ == "__main__":
    main()
