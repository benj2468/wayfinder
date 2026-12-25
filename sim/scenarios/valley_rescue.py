"""Mountain rescue: search teams in two valleys, joined by Linux gateways on the
ridge between them, and one of the gateways dies.

A ridge keeps the two valleys from hearing each other. Eight radios in each
make up a mesh, on a channel of its own, and two boxes on the ridge hear both.
Each runs Linux with a node in each valley's mesh, and forwards IP packets
between them (design 65, `wayfinder_sim.gateway`)::

      west valley              ridge              east valley
    post w1 w2 w3                                e1 e2 e3 e4
     w4  w5 w6 w7      box-1        box-2         e5 e6 e7 team

A team at the far end of the east valley reports to the command post at the far
end of the west one, ten packets a second, about what a voice call sends. At
`FAIL_AT_S` the box carrying the call loses its battery. At `RECOVER_AT_S`
someone has carried a new one up.

**The question.** Is a gateway a single point of failure, and how long is the
call down? The layouts have the
same radios in the same places:

- `one gateway`: only box-1 is there;
- `two gateways`: box-2 stands by and takes over;
- `one mesh`: no gateways. Both boxes are ordinary nodes with two radios in one
  mesh of everybody, and Wayfinder finds the way round the dead one itself.

The last two also run with keep-alives, a short heartbeat a second from every
radio (`Node.tx_keepalive_interval_ms`). They are there because a standby is
not always enough. Where one valley's radios were reaching box-2 through box-1,
box-2 takes over in time and packets still go to the dead box, until that
valley's mesh finds another way. Keep-alives make that rarer. They do not
shorten the worst of it: wf-g8wy says why.

The time a standby takes is an input, not a finding: `gateway.TAKEOVER_S`,
checked against real Linux gateways in design 65. What the run adds is what
happens around it: the routing in each valley, the packets lost, and the return
of the first box, which must not break the call a second time.

Run (about five minutes on four cores):
`uv run --group sim python sim/scenarios/valley_rescue.py [--seeds N]
[--mac-offset N] [--jobs N]`
"""

from __future__ import annotations

import functools
from collections.abc import Sequence
from dataclasses import dataclass
from statistics import fmean, median

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.gateway import Gateway, JoinedMeshes
from wayfinder_sim.link import Link
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import MacSeed, Simulation
from wayfinder_sim.sweep import arguments, run_over

ONE_GATEWAY = "one gateway"
TWO_GATEWAYS = "two gateways"
ONE_MESH = "one mesh"
TWO_GATEWAYS_KEEPALIVE = "two gateways, keep-alives"
ONE_MESH_KEEPALIVE = "one mesh, keep-alives"
LAYOUTS = (
    ONE_GATEWAY,
    TWO_GATEWAYS,
    TWO_GATEWAYS_KEEPALIVE,
    ONE_MESH,
    ONE_MESH_KEEPALIVE,
)
KEEPALIVE_MS = 1000
"""How often every radio says it is still there, where a layout has it."""

POST = "post"
TEAM = "team"
WEST = (POST, *(f"w{i}" for i in range(1, 8)))
EAST = (*(f"e{i}" for i in range(1, 8)), TEAM)
BOXES = {"box-1": Vec3(1800.0, 0.0, 300.0), "box-2": Vec3(1800.0, 450.0, 300.0)}
SPACING_M = 450.0
EAST_AT_M = 2250.0
"""Where the east valley's grid starts: 450 m past the ridge, as the west's
ends 450 m before it."""

TRICKLE = (1000, 10_000)
CALL_HZ = 10.0
CALL_BYTES = 160
"""20 ms of telephone-quality speech (G.711), sent less often than a real call
would."""
CALL_FROM_S = 60.0
FAIL_AT_S = 120.0
RECOVER_AT_S = 180.0
END_S = 240.0


def build(
    layout: str, seed: int, *, mac_seed: MacSeed = None
) -> tuple[Simulation, JoinedMeshes]:
    """One of `LAYOUTS`. A box is one node with two radios in the single mesh,
    and two nodes on one computer in the joined ones."""
    boxes = ("box-1",) if layout == ONE_GATEWAY else tuple(BOXES)
    joined = layout not in (ONE_MESH, ONE_MESH_KEEPALIVE)
    keepalive = layout in (TWO_GATEWAYS_KEEPALIVE, ONE_MESH_KEEPALIVE)
    in_west = {b: f"{b}.west" if joined else b for b in boxes}
    in_east = {b: f"{b}.east" if joined else b for b in boxes}
    places: dict[str, Vec3] = {}
    for valley, start_m in ((WEST, 0.0), (EAST, EAST_AT_M)):
        for i, name in enumerate(valley):
            row, column = divmod(i, 4)
            places[name] = Vec3(start_m + column * SPACING_M, row * SPACING_M, 2.0)
    for box in boxes:
        places[in_west[box]] = places[in_east[box]] = BOXES[box]
    west = (*WEST, *in_west.values())
    east = (*EAST, *in_east.values())
    radio = FreeSpacePathLoss(
        tx_power_dbm=24.0, max_range_m=700.0, delivery_steepness=1.0
    )
    medium = Medium(FixedRate(6e6, overhead_bytes=30), csma=WIFI_6M)
    sim = Simulation(
        [
            Node(
                n,
                mobility=Static(at),
                trickle=TRICKLE,
                tx_keepalive_interval_ms=KEEPALIVE_MS if keepalive else None,
            )
            for n, at in places.items()
        ],
        [
            Link(west, radio, name="west", medium=medium, tx_delay_s=0.0),
            Link(east, radio, name="east", medium=medium, tx_delay_s=0.0),
        ],
        seed=seed,
        timing="arrival",
        mac_seed=mac_seed,
    )
    if not joined:
        return sim, JoinedMeshes(sim, {"all": tuple(places)}, ())
    gateways = [Gateway(b, {"west": in_west[b], "east": in_east[b]}) for b in boxes]
    return sim, JoinedMeshes(sim, {"west": west, "east": east}, gateways)


@dataclass(frozen=True)
class Outcome:
    """One run of the call."""

    layout: str
    seed: int
    failed: str
    """The box whose battery died: the one carrying the call."""
    before: float
    """Share of the call's packets delivered before the failure, 0 to 1."""
    silent_s: float
    """The longest the call went without a single packet arriving, in a gap
    that began while the box was down."""
    outage: float
    """Share delivered while the box was down."""
    after: float
    """Share delivered from the moment it boots again."""


def run_rescue(layout: str, seed: int, *, mac_seed: MacSeed = None) -> Outcome:
    """Run `layout`, taking down whichever box carries the call at `FAIL_AT_S`."""
    sim, network = build(layout, seed, mac_seed=mac_seed)
    call = network.stream(
        TEAM,
        POST,
        rate_hz=CALL_HZ,
        start_s=CALL_FROM_S,
        duration_s=END_S - CALL_FROM_S,
        payload_bytes=CALL_BYTES,
    )
    sim.run(until_s=FAIL_AT_S, sample_interval_ms=10_000)
    if layout in (ONE_MESH, ONE_MESH_KEEPALIVE):
        failed = carrying(sim)
        sim.fail_node(failed, at_s=FAIL_AT_S, recover_s=RECOVER_AT_S)
    else:
        assert network.active is not None
        failed = network.active
        network.fail_gateway(failed, at_s=FAIL_AT_S, recover_s=RECOVER_AT_S)
    sim.run(until_s=END_S + 1.0, sample_interval_ms=10_000)

    silent_s = max(
        (
            gap.end_s - gap.start_s + 1.0 / CALL_HZ
            for gap in call.outages()
            if FAIL_AT_S <= gap.start_s < RECOVER_AT_S
        ),
        default=0.0,
    )
    return Outcome(
        layout=layout,
        seed=seed,
        failed=failed,
        before=call.delivery_ratio(CALL_FROM_S, FAIL_AT_S - 0.001) or 0.0,
        silent_s=silent_s,
        outage=call.delivery_ratio(FAIL_AT_S, RECOVER_AT_S - 0.001) or 0.0,
        after=call.delivery_ratio(RECOVER_AT_S) or 0.0,
    )


def carrying(sim: Simulation) -> str:
    """The box on the call's route in the single mesh."""
    path = sim.route_path(TEAM, POST) or ()
    on_it = [box for box in BOXES if box in path]
    if not on_it:
        raise RuntimeError(f"the call has no route over the ridge: {path}")
    return on_it[0]


def _run_seed(seed: int, layout: str, mac_offset: int) -> list[Outcome]:
    return [run_rescue(layout, seed, mac_seed=seed + mac_offset)]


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
    args = arguments(__doc__, seeds=40, export=False).parse_args()
    runs = run_sweep(range(args.seeds), mac_offset=args.mac_offset, jobs=args.jobs)
    print(f"Mountain rescue, {args.seeds} seeds. The box carrying the call dies.")
    print(f"{'':25}   delivered, mean               longest silence")
    print(f"{'':25}   before    box down   box back   median    worst   over 5 s")
    for layout, outcomes in runs.items():
        silences = [o.silent_s for o in outcomes]
        print(
            f"{layout:25}   {fmean(o.before for o in outcomes):6.1%}"
            f"   {fmean(o.outage for o in outcomes):6.1%}"
            f"     {fmean(o.after for o in outcomes):6.1%}"
            f"     {median(silences):4.1f} s   {max(silences):4.1f} s"
            f"   {sum(t > 5.0 for t in silences)} of {len(silences)}"
        )


if __name__ == "__main__":
    main()
