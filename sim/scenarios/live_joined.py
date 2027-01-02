"""Two small meshes joined by two ordinary Linux routers, with real `ping` and
`keepalived` (design 65 §2).

Host `a` is in mesh A (10.1.0.0/24) and host `b` in mesh B (10.2.0.0/24), each
one relay away from the border. Routers `x` and `y` each carry one node in
each mesh: two radios, two mesh interfaces in one namespace, and the kernel's
IP forwarding between them. keepalived gives the active router each mesh's
gateway address, `.254`, and a host's default route points there. Nothing in
Wayfinder knows the other mesh exists.

`--cut-router S` powers router `x` off, both radios, S seconds into the run,
and the run reports how long `ping` went unanswered while `y` took over.

Needs Linux, iproute2, ping, keepalived and root:

    sudo .venv/bin/python sim/scenarios/live_joined.py --cut-router 20

A user namespace is root enough, with no sudo:

    unshare -rnm sh -c 'mount -t tmpfs none /run && \\
        .venv/bin/python sim/scenarios/live_joined.py --cut-router 20'

It is a place to try software, not a measurement: a live run does not repeat
exactly (see `sim/README.sim.md`, "Real programs over the simulated radios").
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import itertools
import re
import subprocess
import tempfile
import time
from pathlib import Path

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.live import LiveReport, LiveRun, TapPort
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

WARMUP_S = 20.0
"""Simulated before the clock goes live, for the routes to settle."""

# 450 m hops on a 700 m radio: each host is two hops from either router.
POSITIONS = {
    "a": (0.0, 0.0),
    "ar": (450.0, 0.0),
    "xa": (900.0, -100.0),
    "ya": (900.0, 100.0),
    "xb": (901.0, -100.0),
    "yb": (901.0, 100.0),
    "br": (1350.0, 0.0),
    "b": (1800.0, 0.0),
}
MESHES = {"A": ("a", "ar", "xa", "ya"), "B": ("xb", "yb", "br", "b")}
ADDRESSES = {
    "a": "10.1.0.1",
    "xa": "10.1.0.2",
    "ya": "10.1.0.3",
    "xb": "10.2.0.2",
    "yb": "10.2.0.3",
    "b": "10.2.0.1",
}
"""The relays `ar` and `br` host nothing: they only carry the mesh."""
GATEWAY = {"A": "10.1.0.254", "B": "10.2.0.254"}
PRIORITY = {"x": 150, "y": 100}
"""`x` starts active. With `nopreempt` it does not take the role back."""


def build_simulation(seed: int = 0, *, cut_router_s: float | None = None) -> Simulation:
    """The scene, with router `x` (both its radios) powered off at
    `cut_router_s` in simulated time. Each mesh has a link of its own, so
    they never merge."""
    nodes = [Node(n, mobility=Static(Vec3(*p, 2.0))) for n, p in POSITIONS.items()]
    radio = FreeSpacePathLoss(
        tx_power_dbm=24.0, max_range_m=700.0, delivery_steepness=1.0
    )
    links = [
        Link(
            members,
            radio,
            name=mesh,
            medium=Medium(FixedRate(6e6, overhead_bytes=30), csma=WIFI_6M),
            tx_delay_s=0.0,
        )
        for mesh, members in MESHES.items()
    ]
    sim = Simulation(nodes, links, seed=seed, timing="arrival")
    if cut_router_s is not None:
        for node in ("xa", "xb"):
            sim.fail_node(node, at_s=cut_router_s)
    return sim


def keepalived_conf(router: str) -> str:
    """Router `router`'s keepalived configuration. What worked (design 65
    §2): unicast adverts to the one peer, since a multicast one is flooded to
    every radio in the mesh, and one sync group, so the router that holds
    mesh A's gateway also holds mesh B's and traffic never enters by one
    router and leaves by the other."""
    peer = "y" if router == "x" else "x"
    conf = (
        "global_defs { vrrp_garp_master_refresh 10 }\n"
        "vrrp_sync_group G { group { A B } }\n"
    )
    for i, mesh in enumerate(MESHES):
        m = mesh.lower()
        conf += (
            f"vrrp_instance {mesh} {{\n"
            "  state BACKUP\n"
            "  nopreempt\n"
            f"  interface mesh{i}\n"
            f"  virtual_router_id {i + 1}\n"
            f"  priority {PRIORITY[router]}\n"
            "  advert_int 1\n"
            f"  unicast_src_ip {ADDRESSES[router + m]}\n"
            f"  unicast_peer {{ {ADDRESSES[peer + m]} }}\n"
            f"  virtual_ipaddress {{ {GATEWAY[mesh]}/24 }}\n"
            "}\n"
        )
    return conf


@dataclasses.dataclass(frozen=True)
class JoinedRun:
    """What `ping` from `a` to `b` saw, one request every 0.1 s."""

    replies: int
    ttl: int | None
    """Of a reply: 63 is one IP hop, so it was routed."""
    median_rtt_ms: float | None
    longest_gap_s: float
    """Between two replies, wall time."""
    report: LiveReport


def run_live(
    duration_s: float,
    *,
    seed: int = 0,
    cut_router_s: float | None = None,
    prefix: str = "wfj",
) -> JoinedRun:
    """Run the scene for `duration_s` of wall time, pinging `b` from `a`.
    `cut_router_s` counts from the moment the clock goes live."""
    sim = build_simulation(
        seed, cut_router_s=None if cut_router_s is None else WARMUP_S + cut_router_s
    )
    sim.run(until_s=WARMUP_S)
    tmp = Path(tempfile.mkdtemp(prefix="live_joined-"))

    def ns(node: str) -> list[str]:
        return ["ip", "netns", "exec", f"{prefix}-{node}"]

    with contextlib.ExitStack() as stack:
        ports = {
            n: stack.enter_context(TapPort(f"{prefix}-{n}", sim.mac(n), f"{a}/24"))
            for n, a in ADDRESSES.items()
        }
        for router in "xy":
            box, second = f"{prefix}-{router}a", f"{prefix}-{router}b"
            # One machine, two mesh interfaces: mesh B's moves in beside A's.
            _run("ip", "-n", second, "link", "set", "mesh0", "down")
            _run("ip", "-n", second, "link", "set", "mesh0", "name", "mesh1")
            _run("ip", "-n", second, "link", "set", "mesh1", "netns", box)
            _run("ip", "-n", box, "addr", "add", f"{ADDRESSES[router + 'b']}/24",
                 "dev", "mesh1")  # fmt: skip
            _run("ip", "-n", box, "link", "set", "mesh1", "up")
            _run(*ns(f"{router}a"), "sysctl", "-qw", "net.ipv4.ip_forward=1")
            conf = tmp / f"{router}.conf"
            conf.write_text(keepalived_conf(router))
            log = stack.enter_context((tmp / f"{router}.log").open("w"))
            keepalived = subprocess.Popen(
                [*ns(f"{router}a"), "keepalived", "-n", "-l", "-D", "-f", str(conf),
                 "-p", str(tmp / f"{router}.pid"),
                 "-r", str(tmp / f"{router}-vrrp.pid")],
                stdout=log, stderr=subprocess.STDOUT,
            )  # fmt: skip
            stack.callback(_stop, keepalived)
        _run("ip", "-n", f"{prefix}-a", "route", "add", "default", "via", GATEWAY["A"])
        _run("ip", "-n", f"{prefix}-b", "route", "add", "default", "via", GATEWAY["B"])
        # keepalived elects in a few seconds; ping from then on.
        ping = subprocess.Popen(
            ["sh", "-c", 'sleep 7; exec "$@"', "ping", *ns("a"), "ping", "-D",
             "-i", "0.1", "-w", str(int(duration_s - 9)), ADDRESSES["b"]],
            stdout=subprocess.PIPE, text=True,
        )  # fmt: skip
        stack.callback(_stop, ping)
        start = time.time()
        report = LiveRun(sim, ports).run(duration_s)
        out = ping.communicate(timeout=10)[0]
    return summarise(out, start, report)


def summarise(ping_output: str, start: float, report: LiveReport) -> JoinedRun:
    """Read `ping -D`'s replies: their count, TTL, median time and the longest
    wait between two of them."""
    replies = [
        (float(m[1]) - start, int(m[2]), float(m[3]))
        for m in re.finditer(
            r"\[([\d.]+)\] \d+ bytes from .*ttl=(\d+) time=([\d.]+)", ping_output
        )
    ]
    times = sorted(r[2] for r in replies)
    gaps = [b[0] - a[0] for a, b in itertools.pairwise(replies)]
    return JoinedRun(
        replies=len(replies),
        ttl=replies[0][1] if replies else None,
        median_rtt_ms=times[len(times) // 2] if times else None,
        longest_gap_s=max(gaps, default=float("inf")),
        report=report,
    )


def _run(*args: str) -> None:
    done = subprocess.run(args, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise OSError(f"{' '.join(args)}: {done.stderr.strip()}")


def _stop(program: subprocess.Popen) -> None:
    if program.poll() is None:
        program.terminate()
    try:
        program.wait(timeout=5)
    except subprocess.TimeoutExpired:
        program.kill()
        program.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n\n")[0])
    parser.add_argument("--duration", type=float, default=45.0, metavar="S")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument(
        "--cut-router", type=float, metavar="S", help="power router x off after S"
    )
    parser.add_argument("--prefix", default="wfj", help="of the namespaces' names")
    args = parser.parse_args()
    run = run_live(
        args.duration, seed=args.seed, cut_router_s=args.cut_router, prefix=args.prefix
    )
    print(
        f"seed {args.seed}: {run.replies} replies, ttl {run.ttl}, "
        f"median {run.median_rtt_ms} ms, longest gap {run.longest_gap_s:.1f} s"
    )
    print(run.report.summary())


if __name__ == "__main__":
    main()
