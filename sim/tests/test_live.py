"""Real programs over the simulated radios: `Simulation.host_send` and the
wall-clock loop of `wayfinder_sim.live`.

The loop runs here on a fake clock, so these tests take no wall time and are
deterministic. `test_ping_crosses_the_simulated_relay` is the one that uses
real kernel interfaces, and skips without root or `/dev/net/tun`.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.link import Link
from wayfinder_sim.live import (
    HostPort,
    LiveReport,
    LiveRun,
    ManagementPort,
    TapPort,
)
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

import live_mesh

ETHERTYPE_TEST = b"\x88\xb5"


def line(
    timing: str = "arrival", tx_delay_s: float = 0.001, mesh: Mesh | None = None
) -> Simulation:
    """`base — relay — scout` over perfect wires, routes already learned."""
    sim = Simulation(
        [Node(n, credential=Credential()) for n in ("base", "relay", "scout")],
        [
            Link(("base", "relay"), PerfectWire(), tx_delay_s=tx_delay_s),
            Link(("relay", "scout"), PerfectWire(), tx_delay_s=tx_delay_s),
        ],
        seed=0,
        timing=timing,
        mesh=mesh,
    )
    sim.run(until_s=10.0)
    return sim


def eth(sim: Simulation, src: str, dest: str, body: bytes) -> bytes:
    """An Ethernet frame from `src`'s host to `dest`'s (`"*"`: broadcast)."""
    to = b"\xff" * 6 if dest == "*" else bytes(sim.mac(dest).bytes)
    return to + bytes(sim.mac(src).bytes) + ETHERTYPE_TEST + body


class Clock:
    """Wall time that moves only when the loop waits, or a test says so."""

    def __init__(self) -> None:
        self.now_s = 1000.0

    def __call__(self) -> float:
        return self.now_s


class FakePort(HostPort):
    """A host whose frames arrive at set wall times."""

    def __init__(self, clock: Clock, outbox: list[tuple[float, bytes]] = ()) -> None:
        self.clock = clock
        self.start_s = clock()
        self.outbox = list(outbox)
        self.got: list[tuple[float, bytes]] = []

    def fileno(self) -> int:
        return -1

    def read(self) -> bytes | None:
        if self.outbox and self.start_s + self.outbox[0][0] <= self.clock():
            return self.outbox.pop(0)[1]
        return None

    def write(self, frame: bytes) -> bool:
        self.got.append((self.clock() - self.start_s, frame))
        return True


def fake_wait(clock: Clock, ports: dict[str, FakePort], slowdown_s: float = 0.0):
    """Sleep on the fake clock until the timeout or the next host frame.
    `slowdown_s` is how long each wake overruns: a machine that is too slow."""

    def wait(timeout_s: float) -> list[str]:
        due = [p.start_s + p.outbox[0][0] - clock() for p in ports.values() if p.outbox]
        clock.now_s += max(0.0, min([timeout_s, *due])) + slowdown_s
        return [
            p
            for p in ports.values()
            if p.outbox and p.start_s + p.outbox[0][0] <= clock()
        ]

    return wait


def live(sim: Simulation, outbox=None, *, slowdown_s: float = 0.0, run_s: float = 2.0):
    clock = Clock()
    outbox = outbox or {}
    ports = {n: FakePort(clock, outbox.get(n, ())) for n in ("base", "scout")}
    run = LiveRun(sim, ports, clock=clock, wait=fake_wait(clock, ports, slowdown_s))
    return run.run(run_s), ports


def test_host_send_leaves_without_waiting_for_the_next_tick():
    # The tick is 50 ms and each hop waits at most 1 ms, so arriving within
    # 5 ms means the frame did not sit in the router until a tick came round.
    sim = line()
    frame = eth(sim, "scout", "base", b"drive")
    sim.host_send("scout", frame)
    sim.env.run(until=sim.env.now + 5)

    assert sim.poll_local("base") == frame


def test_host_send_from_a_node_that_is_off_goes_nowhere():
    sim = line()
    sim.fail_node("scout", at_s=10.0, recover_s=10.5)
    sim.run(until_s=10.1)
    sim.host_send("scout", eth(sim, "scout", "base", b"late"))
    sim.run(until_s=20.0)

    assert sim.poll_local("base") is None


def test_host_send_refuses_what_is_not_an_ethernet_frame():
    with pytest.raises(ValueError, match="Ethernet"):
        line().host_send("scout", b"short")


def test_a_host_frame_crosses_the_relay_in_wall_time():
    sim = line()
    frame = eth(sim, "scout", "base", b"hello")
    report, ports = live(sim, {"scout": [(0.5, frame)]})

    [(at_s, got)] = ports["base"].got
    assert got == frame
    assert 0.5 <= at_s <= 0.505
    assert ports["scout"].got == []
    assert (report.from_hosts, report.to_hosts) == (1, 1)


def test_a_broadcast_reaches_every_other_host_and_not_its_sender():
    sim = line()
    frame = eth(sim, "scout", "*", b"arp")
    _, ports = live(sim, {"scout": [(0.5, frame)]})

    assert [f for _, f in ports["base"].got] == [frame]
    assert ports["scout"].got == []


def test_the_simulated_clock_follows_the_wall_clock():
    sim = line()
    seen: list[float] = []
    sim.every(0.5, lambda: seen.append(sim.env.now / 1000), start_s=10.5)
    report, _ = live(sim, run_s=2.0)

    assert sim.env.now == pytest.approx(12_000)
    assert seen == pytest.approx([10.5, 11.0, 11.5, 12.0])
    assert report.elapsed_s == pytest.approx(2.0)
    # The mesh has a few hundred events in 2 s; more means the loop is spinning.
    assert report.steps < 500
    assert report.kept_up


def test_a_machine_too_slow_for_the_scene_is_reported():
    report, _ = live(line(), slowdown_s=0.05)

    assert not report.kept_up
    assert report.worst_late_ms == pytest.approx(50)
    assert "too slow" in report.summary()


def test_one_late_moment_does_not_condemn_a_run():
    assert LiveReport(steps=1000, late_steps=5, worst_late_ms=80.0).kept_up
    assert not LiveReport(steps=1000, late_steps=50, worst_late_ms=80.0).kept_up


def test_tick_timing_is_refused():
    # A frame would wait up to a 50 ms tick at every hop: a delay no radio has.
    with pytest.raises(ValueError, match="arrival"):
        LiveRun(line(timing="tick"), {})


def test_a_port_for_an_unknown_node_is_refused():
    with pytest.raises(KeyError):
        LiveRun(line(), {"nobody": FakePort(Clock())})


class FakeOperator:
    """Someone asking a node something at set wall times."""

    def __init__(self, clock: Clock, asks: list[float]) -> None:
        self.start_s = clock()
        self.outbox = [(at_s, b"") for at_s in asks]
        self.served: list[tuple[int, object]] = []
        self.refused = 0

    def fileno(self) -> int:
        return -1

    def serve(self, driver, now_ms: int) -> int:
        self.outbox.pop(0)
        self.served.append((now_ms, driver))
        return 1

    def refuse(self) -> int:
        self.outbox.pop(0)
        self.refused += 1
        return 1


def test_a_node_answers_its_operator_when_asked_and_not_while_it_is_off():
    sim = line()
    before = sim.driver("base")
    sim.fail_node("base", at_s=11.0, recover_s=12.0)
    clock = Clock()
    operator = FakeOperator(clock, [0.5, 1.5, 2.5])
    LiveRun(
        sim,
        {},
        management={"base": operator},
        clock=clock,
        wait=fake_wait(clock, {"base": operator}),
    ).run(3.0)

    # Asked 0.5 s, 1.5 s and 2.5 s after the run went live at 10 s.
    [(first_ms, first), (last_ms, last)] = operator.served
    assert (first_ms, last_ms) == (10_500, 12_500)
    assert operator.refused == 1
    assert first is before
    assert last is sim.driver("base") and last is not before


def test_management_of_an_unknown_node_is_refused():
    with pytest.raises(KeyError):
        LiveRun(line(), {}, management={"nobody": FakeOperator(Clock(), [])})


def test_a_management_port_lends_its_identity_only_while_it_is_open():
    sim = line()
    with ManagementPort(sim, "base") as api:
        identity = api.identity
        assert identity.stat().st_mode & 0o077 == 0
        assert len(identity.read_bytes()) == 32
        assert api.address in api.client_args and str(identity) in api.client_args
        with pytest.raises(OSError, match="binding the management API"):
            ManagementPort(sim, "relay", api.address).__enter__()
    assert not identity.exists()


def test_a_credentialed_node_is_managed_with_its_own_identity():
    sim = line(mesh=Mesh(root_seed=bytes(32)))
    with ManagementPort(sim, "base") as api:
        assert api.identity.read_bytes() == sim.keypair("base").seed


REPO = Path(__file__).resolve().parents[2]
CTL = shutil.which("wayfinderctl") or str(REPO / "target/debug/wayfinder-ctl")
needs_ctl = pytest.mark.skipif(
    not os.access(CTL, os.X_OK),
    reason="needs wayfinderctl (cargo build -p wayfinder-ctl)",
)


@needs_ctl
@pytest.mark.parametrize(
    "mesh", [None, Mesh(root_seed=bytes(32))], ids=["open", "auth"]
)
def test_wayfinderctl_reads_a_live_nodes_routes(mesh):
    sim = line(mesh=mesh)
    done: list[subprocess.CompletedProcess] = []

    def ask(args: str) -> None:
        command = [CTL, *shlex.split(args), "--output", "json", "routes"]
        done.append(
            subprocess.run(
                command, capture_output=True, text=True, check=False, timeout=20
            )
        )

    with ManagementPort(sim, "base") as api:
        asking = threading.Thread(target=ask, args=(api.client_args,))
        asking.start()
        LiveRun(sim, {}, management={"base": api}).run(3.0)
        asking.join()

    assert done[0].returncode == 0, done[0].stderr
    known = [bytes(e["destination"]) for e in json.loads(done[0].stdout)["entries"]]
    assert bytes(sim.mac("scout").bytes) in known


def scrape(client_args: str) -> str:
    """The page `wayfinderctl exporter` renders for one node: the command that
    reads a node's alarms."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        listen = "{}:{}".format(*probe.getsockname())
    command = [CTL, *shlex.split(client_args), "exporter", "--listen", listen]
    exporter = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        give_up_s = time.monotonic() + 10
        while True:
            try:
                with urllib.request.urlopen(
                    f"http://{listen}/metrics", timeout=10
                ) as page:
                    return page.read().decode()
            except urllib.error.URLError:  # Not listening yet.
                if time.monotonic() > give_up_s:
                    raise
                time.sleep(0.05)
    finally:
        exporter.terminate()
        exporter.wait()


# Skipped in CI, which does not build `wayfinderctl` for the Python job (wf-ctl7).
@needs_ctl
def test_a_nodes_alarms_are_its_own():
    sim = line(mesh=Mesh(root_seed=bytes(32)))
    stranger = b"\x02\x00\x00\x00\x00\x63"
    batman, unicast, no_proof = b"\x43\x05", b"\x03", bytes(40)
    sim.driver("base").push_rx(
        0, bytes(sim.mac("base").bytes) + stranger + batman + unicast + no_proof
    )
    sim.run(until_s=12.0)
    pages: dict[str, str] = {}

    with ManagementPort(sim, "base") as base, ManagementPort(sim, "relay") as relay:
        ports = {"base": base, "relay": relay}
        asking = [
            threading.Thread(
                target=lambda n=name, a=port.client_args: pages.update({n: scrape(a)})
            )
            for name, port in ports.items()
        ]
        for thread in asking:
            thread.start()
        LiveRun(sim, {}, management=ports).run(4.0)
        for thread in asking:
            thread.join()

    # By its subject: neighbours raise the same kind while they are enrolling.
    alarm = (
        'wayfinder_alarm_active{kind="unauthenticated_traffic",severity="info",'
        'node="02:00:00:00:00:63"}'
    )
    assert "wayfinder_up 1" in pages["base"] and "wayfinder_up 1" in pages["relay"]
    assert alarm in pages["base"]
    assert alarm not in pages["relay"]


needs_tap = pytest.mark.skipif(
    not (
        sys.platform == "linux"
        and os.geteuid() == 0
        and os.path.exists("/dev/net/tun")
        and shutil.which("ip")
        and shutil.which("ping")
    ),
    reason="needs root, /dev/net/tun, ip and ping",
)


@needs_tap
def test_ping_crosses_the_simulated_relay():
    sim = line()
    names = {n: f"wft{os.getpid() % 10000}-{n}" for n in ("base", "scout")}
    with (
        TapPort(names["base"], sim.mac("base"), "10.77.0.1/24") as base,
        TapPort(names["scout"], sim.mac("scout"), "10.77.0.2/24") as scout,
    ):
        out: list[subprocess.CompletedProcess] = []
        ping = threading.Thread(
            target=lambda: out.append(
                subprocess.run(
                    ["ip", "netns", "exec", names["scout"]]
                    + ["ping", "-c", "5", "-i", "0.2", "-W", "1", "10.77.0.1"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            )
        )
        ping.start()
        LiveRun(sim, {"base": base, "scout": scout}).run(3.0)
        ping.join()

    assert " 0% packet loss" in out[0].stdout, out[0].stdout + out[0].stderr
    listed = subprocess.run(
        ["ip", "netns"], capture_output=True, text=True, check=True
    ).stdout
    assert names["base"] not in listed and names["scout"] not in listed


@needs_tap
def test_a_namespace_that_already_exists_is_left_alone():
    name = f"wft{os.getpid() % 10000}-taken"
    mac = line().mac("base")
    with TapPort(name, mac, "10.77.0.1/24"):
        with pytest.raises(OSError, match="exists"):
            TapPort(name, mac, "10.77.0.1/24").__enter__()
        listed = subprocess.run(
            ["ip", "netns"], capture_output=True, text=True, check=True
        ).stdout
        assert name in listed


@pytest.mark.parametrize("seed", range(5))
def test_the_live_scene_moves_to_the_relay_and_loses_the_scout_without_it(seed):
    sim = live_mesh.build_simulation(seed, set_off_s=20.0, cut_relay_s=70.0)
    flow = sim.stream("scout", "base", rate_hz=5, start_s=15.0, duration_s=105.0)

    sim.run(until_s=25.0)
    assert sim.route_path("base", "scout") == ("base", "scout")
    sim.run(until_s=65.0)
    assert sim.route_path("base", "scout") == ("base", "relay", "scout")
    sim.run(until_s=120.0)

    # Not the seconds in between: the reroute at the crest takes up to 10 s.
    assert flow.delivery_ratio(end_s=39.0) > 0.95
    # Not higher: the base and the scout can't hear each other, so their
    # repeats of the relay's adverts collide at it. After 16 misses in a row
    # the relay drops the base as a next hop for a second or so (wf-qbii).
    # Seed 1 does.
    assert flow.delivery_ratio(start_s=56.0, end_s=69.0) > 0.85
    # Not zero: at seven tries a packet, one in a few hundred makes it past
    # the ridge.
    assert flow.delivery_ratio(start_s=71.0) < 0.02
