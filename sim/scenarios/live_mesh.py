"""Real programs on a simulated mesh: a scout drives over a ridge, and a relay
parked on the crest keeps it in touch with its base.

Unlike the other scenarios this one runs at wall-clock speed and carries
whatever you run on it. Each node gets a network namespace whose only way out
is its simulated radio (`wayfinder_sim.live`), so the packets of an unmodified
program go through the real routing code and take the airtime, losses and
terrain shadows of the scene. When the scout passes the crest its direct link
dies and the route moves to the relay; `--cut-relay` then powers the relay off.

It is a place to try software, not a measurement: a live run does not repeat
exactly, and the radio is generic (6 Mb/s, no carrier sense, no link-layer
retries), so throughput here says nothing about a particular product's.

Needs Linux, root and iproute2:

    sudo .venv/bin/python sim/scenarios/live_mesh.py --duration 90

and, while it runs, in another terminal:

    sudo ip netns exec wf-scout ping 10.77.0.1

`--run NODE COMMAND` starts a command on a node when the scout sets off, and
may be repeated, so a ROS 2 talker and listener need no second terminal.

`--manage` serves each node's management API on this machine, on ports 7700 to
7702 unless told otherwise, and prints what to pass `wayfinderctl`,
`wayfinder-tui` or `wayfinder-web` to look inside that node.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import shlex
import signal
import subprocess
import sys

from wayfinder_sim.channel import FreeSpacePathLoss, TerrainMasked
from wayfinder_sim.link import Link
from wayfinder_sim.live import LiveReport, LiveRun, ManagementPort, TapPort
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3, Waypoints
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.terrain import GaussianPeak, MountainRange, TerrainFollowing

RIDGE = MountainRange(
    peaks=(GaussianPeak(x=500.0, y=0.0, height_m=60.0, sigma_m=120.0),)
)
ANTENNA_M = 2.0
MAST_M = 10.0
"""The relay's, so that the ridge's own shoulders do not shadow it."""
SCOUT_START_M = 150.0
SCOUT_END_M = 900.0
SPEED_M_S = 15.0
TX_DELAY_S = 0.005
"""Stands in for carrier sense, which the medium does not model (wf-csma).
Programs that talk at once, as ROS 2 nodes do while they discover each other,
otherwise key up over each other: at 0.2 ms, a quarter to a half of receptions
were lost that way and in 2 of 8 runs a ROS 2 listener heard nothing."""
WARMUP_S = 20.0
"""Simulated before the clock goes live, for the routes to settle."""

ADDRESSES = {"base": "10.77.0.1", "relay": "10.77.0.2", "scout": "10.77.0.3"}


def build_simulation(
    seed: int = 0, *, set_off_s: float = WARMUP_S, cut_relay_s: float | None = None
) -> Simulation:
    """The scene, with the scout setting off at `set_off_s` and the relay
    powered off at `cut_relay_s`, both in simulated time."""
    drive = Waypoints(
        points=(Vec3(SCOUT_START_M, 0.0, 0.0), Vec3(SCOUT_END_M, 0.0, 0.0)),
        speed_m_s=SPEED_M_S,
        loop="once",
    )
    nodes = [
        Node("base", mobility=Static(Vec3(0.0, 0.0, ANTENNA_M))),
        Node("relay", mobility=TerrainFollowing(_Parked(500.0), RIDGE, MAST_M)),
        Node(
            "scout",
            mobility=TerrainFollowing(_Delayed(drive, set_off_s), RIDGE, ANTENNA_M),
        ),
    ]
    radio = Link(
        tuple(n.name for n in nodes),
        TerrainMasked(FreeSpacePathLoss(tx_power_dbm=30.0), RIDGE),
        name="radio",
        medium=Medium(FixedRate(6e6, overhead_bytes=30)),
        tx_delay_s=TX_DELAY_S,
    )
    sim = Simulation(nodes, [radio], seed=seed, timing="arrival")
    if cut_relay_s is not None:
        sim.fail_node("relay", at_s=cut_relay_s)
    return sim


@dataclasses.dataclass(frozen=True)
class _Parked:
    x: float

    def position(self, t_s: float) -> Vec3:
        return Vec3(self.x, 0.0, 0.0)


@dataclasses.dataclass(frozen=True)
class _Delayed:
    drive: Waypoints
    start_s: float

    def position(self, t_s: float) -> Vec3:
        return self.drive.position(max(0.0, t_s - self.start_s))


def run_live(
    duration_s: float,
    *,
    seed: int = 0,
    cut_relay_s: float | None = None,
    prefix: str = "wf",
    commands: list[tuple[str, str]] | None = None,
    manage_from: int | None = None,
) -> LiveReport:
    """Run the scene for `duration_s` of wall time. `cut_relay_s` counts from
    the moment the clock goes live, as every printed time does. `manage_from`
    is the first node's management port, the others taking the next ones."""
    sim = build_simulation(
        seed, cut_relay_s=None if cut_relay_s is None else WARMUP_S + cut_relay_s
    )
    sim.run(until_s=WARMUP_S)

    shown: list[object] = [None]

    def show_route() -> None:
        path = sim.route_path("base", "scout")
        if path != shown[0]:
            shown[0] = path
            t_s = sim.env.now / 1000.0 - WARMUP_S
            route = " > ".join(path) if path else "none"
            print(
                f"[{t_s:6.1f} s] scout at {sim.position('scout').x:.0f} m, "
                f"route from base: {route}",
                flush=True,
            )

    sim.every(0.25, show_route, start_s=WARMUP_S)
    with contextlib.ExitStack() as stack:
        ports = {
            name: stack.enter_context(
                TapPort(f"{prefix}-{name}", sim.mac(name), f"{address}/24")
            )
            for name, address in ADDRESSES.items()
        }
        for name, address in ADDRESSES.items():
            print(f"{name}: {address}, `ip netns exec {prefix}-{name} COMMAND`")
        management = {}
        if manage_from is not None:
            for port, name in enumerate(ADDRESSES, start=manage_from):
                api = stack.enter_context(
                    ManagementPort(sim, name, f"127.0.0.1:{port}")
                )
                management[name] = api
                print(f"{name}: `wayfinderctl {api.client_args} routes`", flush=True)
        for node, command in commands or []:
            program = subprocess.Popen(
                ["ip", "netns", "exec", f"{prefix}-{node}", *shlex.split(command)]
            )
            stack.callback(_stop, program)
        return LiveRun(sim, ports, management=management).run(duration_s)


def _stop(program: subprocess.Popen[bytes]) -> None:
    # As Ctrl-C would, so that `ping` and ROS 2 print their closing summary.
    program.send_signal(signal.SIGINT)
    try:
        program.wait(timeout=5)
    except subprocess.TimeoutExpired:
        program.kill()
        program.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n\n")[0])
    parser.add_argument("--duration", type=float, default=90.0, metavar="S")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument(
        "--cut-relay", type=float, metavar="S", help="power the relay off after S"
    )
    parser.add_argument("--prefix", default="wf", help="of the namespaces' names")
    parser.add_argument(
        "--run",
        nargs=2,
        action="append",
        metavar=("NODE", "COMMAND"),
        help="run COMMAND on NODE for the length of the run (repeatable)",
    )
    parser.add_argument(
        "--manage",
        nargs="?",
        type=int,
        const=7700,
        metavar="PORT",
        help="serve the nodes' management APIs on 127.0.0.1, from PORT up "
        "(default %(const)s)",
    )
    args = parser.parse_args()
    for node, _ in args.run or []:
        if node not in ADDRESSES:
            parser.error(f"--run: no node {node!r}, only {', '.join(ADDRESSES)}")
    report = run_live(
        args.duration,
        seed=args.seed,
        cut_relay_s=args.cut_relay,
        prefix=args.prefix,
        commands=[(node, command) for node, command in args.run or []],
        manage_from=args.manage,
    )
    print(report.summary())
    if not report.kept_up:
        sys.exit(1)


if __name__ == "__main__":
    main()
