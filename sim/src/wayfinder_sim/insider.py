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
own data too, or sends it late. A wormhole is not modelled here.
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
