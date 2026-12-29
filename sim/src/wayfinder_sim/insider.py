"""A member of the mesh that misbehaves at forwarding — the insider half of a
red-team scenario.

`forge` and `Simulation.inject` model an attacker with no credentials. This
models one holding a captured radio: its router, certificate and keys are all
genuine, and its firmware simply declines to put some of what the router
produced on the air, or puts it there late. `Simulation.misbehave` applies an
`Insider` to a node's egress, so nothing is forged and there is nothing for a
signature check to refuse. The exception is `junk`, which changes the payload
of data and signs the result for the next hop with the radio's own key.

The filter reads only the BATMAN packet-type byte. It therefore cannot tell a
frame the node relays from one it originated: a node dropping data drops its
own data too, or sends it late. `ReportDropper` reads further, into the clear
header of tracked data and delivery reports, but not who sent the frame last
either. A wormhole is not modelled here.
"""

from __future__ import annotations

import dataclasses
import math
from random import Random
from typing import Literal

from . import forge

DATA_PACKET_TYPES = frozenset(
    {
        forge.PACKET_BCAST,
        forge.PACKET_UNICAST,
        forge.PACKET_UNICAST_TRACKED,
        forge.PACKET_UNICAST_TRACKED_OPEN,
        forge.PACKET_MCAST,
    }
)
"""The packet types carrying application payloads. Everything else (adverts,
heartbeats, next-hop proofs, delivery reports, certificate and probe traffic)
is control."""

TRACKED_PACKET_TYPES = frozenset(
    {forge.PACKET_UNICAST_TRACKED, forge.PACKET_UNICAST_TRACKED_OPEN}
)
"""Data whose arrival the destination reports back (design 46)."""

REPORT_PACKET_TYPES = frozenset(
    {forge.PACKET_DELIVERY_REPORT, forge.PACKET_DELIVERY_REPORT_OPEN}
)
"""The reports it sends."""


_DATA_HEADER_LEN = {
    forge.PACKET_UNICAST: 9,
    forge.PACKET_UNICAST_TRACKED: 31,
    forge.PACKET_UNICAST_TRACKED_OPEN: 23,
}
"""The header of each kind of directed data, end-to-end tag included."""


@dataclasses.dataclass(frozen=True)
class Insider:
    """What a captured node refuses to transmit, transmits late, or changes."""

    drop_types: frozenset[int] | None
    """The BATMAN packet types subject to dropping, or `None` for every frame
    the node emits."""

    drop_fraction: float = 1.0
    """The share of those frames dropped, each decided independently."""

    delay_ms: float = 0.0
    """How long a frame of `delay_types` is held before it goes on the air."""

    delay_types: frozenset[int] | None = DATA_PACKET_TYPES
    """The BATMAN packet types held for `delay_ms`, or `None` for every frame
    the node emits. Ignored while `delay_ms` is zero."""

    tx_delay_ms: float = 0.0
    """The most its radio waits before sending a frame, in place of its link's
    `Link.tx_delay_s`, under `Simulation(timing="arrival")` (design 50 §3.2).
    A stock radio's random wait binds a stock controller, not someone racing
    to get their copy out first, so the default is the worst case: none. Set
    it for a polite insider. Separate from `delay_ms`, which holds chosen
    frames for a fixed time before they join the queue."""

    junk: Literal["swap", "strip"] | None = None
    """Send directed data with its header intact and its payload zeroed
    (`"swap"`) or removed (`"strip"`). Applies to what `drop_types` lets
    through."""

    def __post_init__(self) -> None:
        if not 0.0 <= self.drop_fraction <= 1.0:
            raise ValueError(f"drop_fraction={self.drop_fraction} is not in [0, 1]")
        if not (math.isfinite(self.delay_ms) and self.delay_ms >= 0.0):
            raise ValueError(f"delay_ms={self.delay_ms} is not a finite time >= 0")
        if not (math.isfinite(self.tx_delay_ms) and self.tx_delay_ms >= 0.0):
            raise ValueError(
                f"tx_delay_ms={self.tx_delay_ms} is not a finite time >= 0"
            )

    @classmethod
    def selective_forwarding(cls) -> Insider:
        """Take part in routing perfectly and drop every data frame. No metric
        built from adverts can see this."""
        return cls(DATA_PACKET_TYPES)

    @classmethod
    def grayhole(cls, drop_fraction: float) -> Insider:
        """Selective forwarding of only `drop_fraction` of data frames — the
        version that looks like a bad radio."""
        return cls(DATA_PACKET_TYPES, drop_fraction)

    @classmethod
    def blackhole(cls) -> Insider:
        """Transmit nothing at all, control included: it hears the mesh and
        contributes nothing to it, so its neighbours see it go silent."""
        return cls(None)

    @classmethod
    def delaying(
        cls, delay_ms: float, packet_types: frozenset[int] | None = DATA_PACKET_TYPES
    ) -> Insider:
        """Drop nothing and hold `packet_types` (data by default, `None` for
        everything) for `delay_ms`. Held frames keep their order among
        themselves, but frames not held overtake them, and an authenticated
        next hop then refuses a directed one whose replay counter is behind: a
        delay of data alone also loses some of it."""
        if not delay_ms > 0.0:
            raise ValueError(f"delay_ms={delay_ms} delays nothing")
        return cls(frozenset(), delay_ms=delay_ms, delay_types=packet_types)

    @classmethod
    def junk_forwarding(cls, *, strip: bool = False) -> Insider:
        """Relay the header of every directed data frame, and a payload of
        zeros or (`strip`) none. The next hop accepts and carries it like any
        other; only an end-to-end check at the destination can tell."""
        return cls(frozenset(), junk="strip" if strip else "swap")

    def unicast_loss(self) -> float:
        """The share of directed data frames (`PACKET_UNICAST`) this firmware
        withholds or turns to junk: what a route through it loses beyond its
        channel.

        Delay is not counted. A held frame still goes on the air, and the share
        an authenticated next hop then refuses for being behind its replay
        counter depends on the traffic around it, not on the insider alone."""
        if self.junk is not None:
            return 1.0
        if self.drop_types is not None and forge.PACKET_UNICAST not in self.drop_types:
            return 0.0
        return self.drop_fraction

    def drops(self, frame: bytes, rng: Random) -> bool:
        """Whether this firmware withholds `frame`, a complete link frame.
        Draws from `rng` only for a frame it might drop."""
        if not _is_one_of(frame, self.drop_types):
            return False
        return self.drop_fraction >= 1.0 or rng.random() < self.drop_fraction

    def holds_ms(self, frame: bytes) -> float:
        """How long this firmware sits on `frame` before sending it; zero for a
        frame it passes straight on."""
        if self.delay_ms and _is_one_of(frame, self.delay_types):
            return self.delay_ms
        return 0.0

    def junk_body(self, frame: bytes, trailer_len: int) -> bytes | None:
        """What this firmware sends as the body of `frame`, whose last
        `trailer_len` bytes are its proof for the next hop. `None` for a frame
        it leaves as it is."""
        if self.junk is None or not _is_one_of(frame, frozenset(_DATA_HEADER_LEN)):
            return None
        body = frame[forge.LINK_HEADER_LEN : len(frame) - trailer_len]
        header_len = _DATA_HEADER_LEN[frame[forge.LINK_HEADER_LEN]]
        if len(body) < header_len:
            return None
        payload = b"" if self.junk == "strip" else bytes(len(body) - header_len)
        return body[:header_len] + payload


REPORT_COVERS = 64
"""How many frames one delivery report speaks for: the highest number that
arrived and the 63 before it."""

SAME_RUN_GAP = 8
"""How far apart two frames of a flow may be numbered and still count as
carried in a row: frames lost before they reach the radio leave gaps."""


@dataclasses.dataclass(frozen=True)
class ReportDropper(Insider):
    """Design 46 §4.2's insider on the reports' way back. It drops a flow's
    delivery reports unless it carries that flow itself, so every other next
    hop reads as losing data and it reads as good. It relays the data it is
    given, less `drop_fraction` of it.

    A flow is known by its (source, destination), read from the clear header.
    "Carries" means that a report still covers a frame it was given to relay,
    `REPORT_COVERS` back from the report's newest."""

    drop_types: frozenset[int] | None = DATA_PACKET_TYPES
    drop_fraction: float = 0.0

    wait_frames: int = 1
    """How many frames of a flow in a row it must have been given before it
    passes that flow's reports. A report also confirms frames that went another
    way and are not judged yet. Waiting lets those time out as lost first."""

    by_number: bool = False
    """Drop tracked data by its frame number, the first `drop_fraction` of each
    8, instead of by chance. The source folds its verdicts 8 at a time (design
    46 §3.4), so a share of up to half never reaches its alarm without other
    losses. Data that carries no number is still dropped by chance."""

    _carried: dict[bytes, tuple[int, int]] = dataclasses.field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    """By source and destination, the newest frame number given to it and how
    many it was given in a row. `Simulation.misbehave` starts each radio with
    its own."""

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.wait_frames < 1:
            raise ValueError(f"wait_frames={self.wait_frames} is less than one frame")
        if self.by_number and not (self.drop_fraction * 8).is_integer():
            raise ValueError(f"drop_fraction={self.drop_fraction} is not n / 8")

    def drops(self, frame: bytes, rng: Random) -> bool:
        header = frame[forge.LINK_HEADER_LEN :]
        # Type, version, TTL, dest(6), orig(6), epoch(4), then the number: the
        # same in tracked data and in reports, signed or open.
        dest, orig = header[3:9], header[9:15]
        number = int.from_bytes(header[19:23], "big")
        if len(header) >= 23 and _is_one_of(frame, REPORT_PACKET_TYPES):
            newest, run = self._carried.get(dest + orig, (0, 0))
            return run < self.wait_frames or number - newest >= REPORT_COVERS
        if len(header) >= 23 and _is_one_of(frame, TRACKED_PACKET_TYPES):
            newest, run = self._carried.get(orig + dest, (number, 0))
            if run == 0 or abs(number - newest) > SAME_RUN_GAP:
                self._carried[orig + dest] = (number, 1)
            elif number > newest:
                self._carried[orig + dest] = (number, run + 1)
            if self.by_number:
                return number % 8 < self.drop_fraction * 8
        return super().drops(frame, rng)


def _is_one_of(frame: bytes, packet_types: frozenset[int] | None) -> bool:
    """Whether `frame` is a BATMAN frame of one of `packet_types`; `None`
    matches every frame."""
    if packet_types is None:
        return True
    return (
        int.from_bytes(frame[12:14], "big") == forge.BATMAN_ETHERTYPE
        and len(frame) > forge.LINK_HEADER_LEN
        and frame[forge.LINK_HEADER_LEN] in packet_types
    )
