"""Real programs over simulated radios.

A scenario's own traffic is a stream of numbered packets. `LiveRun` carries
real traffic instead: it ties the simulated clock to the wall clock and gives
chosen nodes a host port, so an unmodified program (`ping`, a ROS 2 graph, a
video stream) sends its packets through the real routing code and across the
scenario's radios, with their airtime, collisions, terrain, movement, jammers
and failures.

`TapPort` is the port for a Linux host: a network namespace whose only
interface leads into one simulated node. Whatever runs in the namespace has
that node's view of the world and no other way out.

    sim = Simulation(nodes, links, timing="arrival")
    sim.run(until_s=20)             # learn the routes first, at full speed
    with TapPort("wf-base", sim.mac("base"), "10.77.0.1/24") as base, ...:
        report = LiveRun(sim, {"base": base, ...}).run(60)
    print(report.summary())

`ManagementPort` serves a node's management API meanwhile, the one a real node
serves, so `wayfinderctl` and the dashboards work on it. It needs neither Linux
namespaces nor root:

    with ManagementPort(sim, "base", "127.0.0.1:7700") as api:
        print(f"wayfinderctl {api.client_args} routes")
        LiveRun(sim, {}, management={"base": api}).run(60)

What it does not promise:

- **A live run is not reproducible.** The seed still fixes the radios' draws,
  but the programs' packets come when the kernel schedules them. Use `stream`
  for a number that has to be the same twice.
- **It is only as good as the machine is fast.** An event handled late is a
  delay the radios did not cause, so a run counts them, and a report whose
  `kept_up` is false must not be read as a measurement of the mesh.
"""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import os
import selectors
import shlex
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import wayfinder_py as wf

from .scenario import Simulation

if TYPE_CHECKING:
    from typing import Self

__all__ = [
    "HOST_MTU",
    "HostPort",
    "LiveReport",
    "LiveRun",
    "ManagementApi",
    "ManagementPort",
    "TapPort",
]

HOST_MTU = 1411
"""The MTU a real node gives its host interface: 1500 less the mesh's
encapsulation (`TapConfig::DEFAULT_MTU` in `libs/wayfinder/src/config.rs`)."""

LATE_MS = 10.0
"""How far behind the wall clock an event may run before it counts as late. A
few times a desktop kernel's scheduling jitter, and small beside the tens of
milliseconds at which a control loop starts to notice."""

LATE_SHARE = 0.01
"""The share of steps that may be late in a run that still counts as having
kept up: one garbage collection is not a machine that is too slow."""

_EARLY_MS = 0.001
"""How far ahead of the wall clock an event may run. Waking a rounding error
before an event would otherwise spin until the clock passed it."""

_BURST = 64
"""Host frames taken from one port before the radios get another turn, so a
program that floods cannot stop the simulated clock."""


class HostPort(Protocol):
    """Where one node's host hands over and collects Ethernet frames."""

    def fileno(self) -> int:
        """A descriptor that is readable when `read` has a frame."""
        ...

    def read(self) -> bytes | None:
        """The next frame the host sent, or `None` if there is none now."""
        ...

    def write(self, frame: bytes) -> bool:
        """Hand the host a frame the mesh delivered. False if it would not
        take it."""
        ...


class ManagementApi(Protocol):
    """Where one node's operators ask it things."""

    def fileno(self) -> int:
        """A descriptor that is readable while a request is waiting."""
        ...

    def serve(self, driver: wf.PyDriver, now_ms: int) -> int:
        """Answer what is waiting from `driver`, the node's router, as of
        `now_ms` in simulated time. Returns how many answers that was."""
        ...

    def refuse(self) -> int:
        """Drop what is waiting: the node is off. Returns how many."""
        ...


@dataclasses.dataclass
class LiveReport:
    """What a live run carried, and whether the machine kept up with it."""

    elapsed_s: float = 0.0
    from_hosts: int = 0
    """Frames programs handed to the mesh."""
    to_hosts: int = 0
    """Frames the mesh delivered to programs."""
    refused: int = 0
    """Delivered frames a host's interface would not take."""
    steps: int = 0
    """Times the loop had simulated events to run."""
    late_steps: int = 0
    """Steps whose earliest event ran more than `LATE_MS` behind time."""
    worst_late_ms: float = 0.0

    @property
    def kept_up(self) -> bool:
        """Whether at most `LATE_SHARE` of steps were late. If not, some of
        the delay and loss the programs saw was the machine's."""
        return self.late_steps <= LATE_SHARE * self.steps

    def summary(self) -> str:
        """The run in one line, saying so if it cannot be trusted."""
        text = (
            f"{self.elapsed_s:.0f} s live: {self.from_hosts} frames from programs, "
            f"{self.to_hosts} delivered; worst event {self.worst_late_ms:.1f} ms late"
        )
        if not self.kept_up:
            text += (
                f". This machine is too slow for this scene ({self.late_steps} of "
                f"{self.steps} steps over {LATE_MS:.0f} ms late): do not trust the timing"
            )
        return text


Wait = Callable[[float], Sequence[HostPort | ManagementApi]]
"""Sleep up to that many seconds, returning early with the ports that have
something waiting."""


class LiveRun:
    """`sim` run against the wall clock, with `ports` attached to the hosts of
    the nodes they are keyed by, and operators to the nodes of `management`.

    A management request is answered from the node's router as it is at that
    moment. A node that is powered off drops its operators' connections, and
    one that has rebooted has forgotten what they changed.

    `sim` must use arrival timing: under tick timing a frame waits at every
    hop for a simulation step, which no radio does. The clock starts wherever
    `sim` already is, so run it to convergence first. `clock` and `wait` exist
    for tests; the defaults are the monotonic clock and a selector over the
    ports.
    """

    def __init__(
        self,
        sim: Simulation,
        ports: Mapping[str, HostPort],
        *,
        management: Mapping[str, ManagementApi] | None = None,
        clock: Callable[[], float] = time.monotonic,
        wait: Wait | None = None,
    ) -> None:
        if sim.timing != "arrival":
            raise ValueError(
                'a live run needs Simulation(timing="arrival"): under tick timing '
                "every hop would add a wait that no radio has"
            )
        self._sim = sim
        self._ports = dict(ports)
        self._management = dict(management or {})
        for name in (*self._ports, *self._management):
            if name not in sim.node_names:
                raise KeyError(name)
        self._clock = clock
        self._wait = wait

    def run(self, duration_s: float) -> LiveReport:
        """Run for `duration_s` of wall time and report on it."""
        if self._wait is not None:
            return self._run(duration_s, self._wait)
        with selectors.DefaultSelector() as selector:
            for port in (*self._ports.values(), *self._management.values()):
                selector.register(port, selectors.EVENT_READ, port)

            def wait(timeout_s: float) -> list[HostPort | ManagementApi]:
                return [key.data for key, _ in selector.select(timeout_s)]

            return self._run(duration_s, wait)

    def _run(self, duration_s: float, wait: Wait) -> LiveReport:
        report = LiveReport()
        env = self._sim.env
        start_s = self._clock()
        origin_ms = env.now
        end_ms = origin_ms + duration_s * 1000.0
        hosts = {id(port): (name, port) for name, port in self._ports.items()}
        operators = {id(api): (name, api) for name, api in self._management.items()}

        def now_ms() -> float:
            return origin_ms + (self._clock() - start_s) * 1000.0

        while True:
            target_ms = min(now_ms() + _EARLY_MS, end_ms)
            self._advance(target_ms, now_ms, report)
            if target_ms >= end_ms:
                report.elapsed_s = self._clock() - start_s
                return report
            next_ms = min(env.peek(), end_ms)
            for ready in wait(max(0.0, (next_ms - now_ms()) / 1000.0)):
                # It was sent now, not at the last event before it.
                self._advance(min(now_ms(), end_ms), now_ms, report)
                if id(ready) in operators:
                    self._answer(*operators[id(ready)])
                    continue
                name, port = hosts[id(ready)]
                for _ in range(_BURST):
                    frame = port.read()
                    if frame is None:
                        break
                    report.from_hosts += 1
                    self._sim.host_send(name, frame)

    def _answer(self, name: str, api: ManagementApi) -> None:
        if self._sim.is_up(name):
            api.serve(self._sim.driver(name), int(self._sim.env.now))
        else:
            api.refuse()

    def _advance(
        self, target_ms: float, now_ms: Callable[[], float], report: LiveReport
    ) -> None:
        """Run every event due by `target_ms`, then hand the hosts what the
        mesh delivered to them."""
        env = self._sim.env
        first_ms = env.peek()
        # Not `run(until=...)`: that leaves its stop marker in the queue, which
        # `peek` would report as an event due now, and the loop would spin.
        here = env.timeout(max(0.0, target_ms - env.now))
        while not here.processed or env.peek() <= target_ms:
            env.step()
        if first_ms > target_ms:
            return
        for name, port in self._ports.items():
            while (frame := self._sim.poll_local(name)) is not None:
                if port.write(frame):
                    report.to_hosts += 1
                else:
                    report.refused += 1
        late_ms = now_ms() - first_ms
        report.steps += 1
        report.late_steps += late_ms > LATE_MS
        report.worst_late_ms = max(report.worst_late_ms, late_ms)


class ManagementPort:
    """`node`'s management API on `address` (`"IP:PORT"`; port 0 picks a free
    one), as a context manager.

    A client proves it may ask by holding the node's own identity, which opens
    every request, as it does on a real node. Entering writes that identity to
    a private file, and leaving deletes it; `client_args` names both the
    address and the file. A node with no credential has no identity, so it is
    lent one that only its management API uses.

    Three answers differ from a real node's. The logs are empty, since every
    simulated node shares one process. A node is never a certificate authority,
    so it has no accounts or enrollment queue. And a certificate can be
    installed only on a node the scenario gave a `Credential`, because an
    address without one does not come from a key.
    """

    def __init__(
        self, sim: Simulation, node: str, address: str = "127.0.0.1:0"
    ) -> None:
        keypair = sim.keypair(node)
        if keypair is None:
            seed = hashlib.sha256(f"{sim.seed}:management:{node}".encode()).digest()
            keypair = wf.PyKeypair.from_seed(seed)
        self._node = node
        self._keypair = keypair
        self._wanted = address
        self._server: wf.PyManagementServer | None = None
        self._folder: tempfile.TemporaryDirectory[str] | None = None

    def __enter__(self) -> Self:
        self._server = wf.PyManagementServer(self._keypair, self._wanted)
        self._folder = tempfile.TemporaryDirectory(prefix="wayfinder-sim-")
        self.identity.write_bytes(self._keypair.seed)
        self.identity.chmod(0o600)
        if (user := os.environ.get("SUDO_UID")) and os.geteuid() == 0:
            # Under sudo, for the person who typed it: their client has no
            # other reason to run as root.
            for path in (self.identity, self.identity.parent):
                os.chown(path, int(user), -1)
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Stop listening, drop every connection and delete the identity."""
        if self._server is not None:
            self._server.close()
            self._server = None
        if self._folder is not None:
            self._folder.cleanup()
            self._folder = None

    def _open(self) -> wf.PyManagementServer:
        if self._server is None:
            raise ValueError(f"the management port of {self._node!r} is not open")
        return self._server

    @property
    def address(self) -> str:
        """The `IP:PORT` it listens on."""
        return self._open().address

    @property
    def identity(self) -> Path:
        """The file holding the identity a client presents."""
        if self._folder is None:
            raise ValueError(f"the management port of {self._node!r} is not open")
        return Path(self._folder.name, f"{self._node}.seed")

    @property
    def client_args(self) -> str:
        """What to pass `wayfinderctl`, `wayfinder-tui` or `wayfinder-web`."""
        return f"--connect {self.address} --identity {shlex.quote(str(self.identity))}"

    def fileno(self) -> int:
        """A descriptor that is readable while a request is waiting."""
        return self._open().fileno()

    def serve(self, driver: wf.PyDriver, now_ms: int) -> int:
        """Answer what is waiting from `driver` as of `now_ms`."""
        return self._open().serve(driver, now_ms)

    def refuse(self) -> int:
        """Drop what is waiting."""
        return self._open().refuse()


_TUNSETIFF = 0x400454CA
_IFF_TAP = 0x0002
_IFF_NO_PI = 0x1000


class TapPort:
    """A node's host as a Linux network namespace called `name`.

    The namespace holds loopback and one interface, `mesh0`, with the node's
    MAC (`mac`, since the mesh delivers by MAC) and `address`
    (`"10.77.0.1/24"`). Run a program in it with
    `ip netns exec NAME COMMAND`. Needs Linux, root and iproute2. Use it as a
    context manager: leaving removes the namespace, and a namespace that
    already exists is refused rather than taken over.
    """

    def __init__(
        self, name: str, mac: wf.PyMac, address: str, *, mtu: int = HOST_MTU
    ) -> None:
        if sys.platform != "linux":
            raise OSError("TapPort needs Linux network namespaces")
        self.name = name
        self._mac = ":".join(f"{b:02x}" for b in bytes(mac.bytes))
        self._address = address
        self._mtu = mtu
        self._fd = -1

    def __enter__(self) -> Self:
        import fcntl

        _ip("netns", "add", self.name)
        try:
            self._fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
            # The kernel picks a free name; it becomes `mesh0` once it is in
            # the namespace, where it cannot clash with another node's.
            request = struct.pack("16sH22x", b"wflive%d", _IFF_TAP | _IFF_NO_PI)
            made = fcntl.ioctl(self._fd, _TUNSETIFF, request)
            device = made[:16].rstrip(b"\0").decode()
            _ip("link", "set", device, "netns", self.name)
            _ip("-n", self.name, "link", "set", device, "name", "mesh0")
            _ip("-n", self.name, "link", "set", "mesh0", "address", self._mac)
            _ip("-n", self.name, "link", "set", "mesh0", "mtu", str(self._mtu))
            _ip("-n", self.name, "addr", "add", self._address, "dev", "mesh0")
            _ip("-n", self.name, "link", "set", "lo", "up")
            _ip("-n", self.name, "link", "set", "mesh0", "up")
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Remove the interface and its namespace. Programs still running in
        the namespace keep it alive, without its interface."""
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1
        _ip("netns", "del", self.name)

    def fileno(self) -> int:
        """The TAP device's descriptor."""
        return self._fd

    def read(self) -> bytes | None:
        """The next frame a program in the namespace sent."""
        try:
            return os.read(self._fd, 65536)
        except BlockingIOError:
            return None

    def write(self, frame: bytes) -> bool:
        """Deliver `frame` to the namespace; False if its interface is down or
        its queue is full."""
        try:
            os.write(self._fd, frame)
        except OSError as e:
            if e.errno in (errno.EIO, errno.EAGAIN, errno.ENOBUFS):
                return False
            raise
        return True


def _ip(*args: str) -> None:
    done = subprocess.run(["ip", *args], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise OSError(f"ip {' '.join(args)}: {done.stderr.strip()}")
