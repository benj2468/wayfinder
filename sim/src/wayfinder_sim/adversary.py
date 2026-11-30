"""The outside attacker: where it is (`Adversary`) and what it hears
(`Wiretap`). It transmits through `Simulation.inject` and `flood`, and jams
through `Simulation.jam`.

`Simulation.wiretap` attaches a `Wiretap` to a link and every frame that
crosses it is recorded, exactly as it appeared on the medium. There is no
node behind it and nothing for a router to reject: a radio link is a shared
medium, and anyone in range hears it.

"In range" is only modelled when the tap is given an `Adversary`
(`wiretap(link, at=...)`), a listener with a position. Without one the tap
hears every frame: the worst case, which suits a protocol attack and
overstates a physical one.

That is worth stating plainly, because a successful wiretap is not a
finding. Wayfinder authenticates and segregates; it never encrypts. A
listener reading application payloads off an authenticated mesh has
confirmed the design, not broken it — and a scenario that records the fact
is documenting the boundary rather than discovering a hole. What *would* be
a finding is a forged frame the mesh accepts, which is `forge` plus
`Simulation.inject`, not this.
"""

from __future__ import annotations

import dataclasses
import math

import wayfinder_py as wf

from .forge import BATMAN_ETHERTYPE, LINK_HEADER_LEN
from .mobility import Mobility


@dataclasses.dataclass(frozen=True)
class Adversary:
    """An attacker with a place in the world. `name` identifies it within one
    `Simulation` and seeds its own random stream; `mobility` is where it is.

    Its radio is the link's own channel model evaluated between it and the
    other end, so range, terrain and the horizon apply to it as to a mesh
    member, whether it is listening (`Simulation.wiretap(at=...)`) or
    transmitting (`inject`, `flood`). By default that is the members' radio;
    `extra_tx_power_db` and `antenna_gain_db` improve (or, negative, weaken)
    it, through `channel.with_gain`, which says which channels can take one.
    """

    name: str
    mobility: Mobility
    extra_tx_power_db: float = 0.0
    """Transmit power above a member's. Does nothing for listening."""
    antenna_gain_db: float = 0.0
    """Antenna gain above a member's, applied to what it sends and to all it
    receives. The antenna is isotropic: jammers and other transmitters are
    amplified as much as the signal wanted, so gain extends how far it hears
    over noise but never improves signal against interference."""
    duty_cycle: float = 1.0
    """Share of time it lets itself transmit, as the same per-frame off-time a
    `Medium` imposes on members. `1.0` sends back to back. It is the
    attacker's own limit: the link's regulatory one never applies to it. Each
    link it transmits into has its own radio and off-time."""
    tx_mw: float | None = None
    """Power it draws while transmitting, which prices `energy_budget_mj`. It
    is not derived from `extra_tx_power_db`: state what the louder radio
    draws."""
    energy_budget_mj: float | None = None
    """Energy it may spend transmitting, over all links and the whole run.
    `None` is unlimited. A frame it cannot afford whole is not sent (and counts
    in `budget_drops`). Listening and idling are not charged."""

    def __post_init__(self) -> None:
        for field in ("extra_tx_power_db", "antenna_gain_db"):
            if not math.isfinite(getattr(self, field)):
                raise ValueError(f"adversary {self.name!r}: {field} must be finite")
        if not 0.0 < self.duty_cycle <= 1.0:
            raise ValueError(f"adversary {self.name!r}: duty_cycle outside (0, 1]")
        if self.tx_mw is not None and not 0.0 < self.tx_mw < math.inf:
            raise ValueError(f"adversary {self.name!r}: tx_mw must be positive")
        if self.energy_budget_mj is not None:
            if not 0.0 <= self.energy_budget_mj < math.inf:
                raise ValueError(
                    f"adversary {self.name!r}: energy_budget_mj must not be negative"
                )
            if self.tx_mw is None:
                raise ValueError(f"adversary {self.name!r}: a budget needs tx_mw")

    @property
    def limited(self) -> bool:
        """Whether its transmissions are bounded by airtime, which only a link
        with a `Medium` can price."""
        return self.duty_cycle < 1.0 or self.energy_budget_mj is not None

    def can_afford(self, airtime_s: float) -> bool:
        """Whether `airtime_s` of transmitting, in total, fits the budget."""
        if self.energy_budget_mj is None:
            return True
        assert self.tx_mw is not None
        cost_mj = airtime_s * self.tx_mw
        # So that a budget of exactly n frames survives float summation.
        return cost_mj <= self.energy_budget_mj * (1.0 + 1e-9)

    @property
    def tx_gain_db(self) -> float:
        """What its transmissions arrive with beyond a member's."""
        return self.extra_tx_power_db + self.antenna_gain_db


@dataclasses.dataclass(frozen=True)
class CapturedFrame:
    """One frame seen crossing a tapped link, with its link header already
    split out — the view an attacker with a packet capture has."""

    t_s: float
    """Simulation time the frame was transmitted."""

    link: str
    """Name of the link it crossed."""

    src: wf.PyMac
    """The source MAC as stamped on the wire. Claimed, not proven: on an
    unauthenticated mesh anything may appear here."""

    dst: wf.PyMac
    """The destination MAC, or `PyMac.BROADCAST` for a flood."""

    protocol: int
    """The EtherType-style protocol field — `0x4305` for mesh traffic."""

    payload: bytes
    """Everything after the 14-byte link header. For mesh traffic its first
    byte is the BATMAN packet type (`forge.PACKET_*`)."""

    raw: bytes
    """The complete frame, header included."""

    @property
    def packet_type(self) -> int | None:
        """The BATMAN sub-type byte, or `None` for a non-mesh frame."""
        if self.protocol != BATMAN_ETHERTYPE or not self.payload:
            return None
        return self.payload[0]

    @property
    def delivered(self) -> bool:
        """Whether the channel actually delivered this frame to anyone.

        A tap sees what was *transmitted*; on a lossy radio that is not the
        same as what arrived. Kept as a property so the distinction stays
        visible in a scenario rather than being quietly assumed away.
        """
        return self._delivered

    _delivered: bool = True


@dataclasses.dataclass
class Wiretap:
    """Everything heard on one link.

    Attached by `Simulation.wiretap`; frames accumulate for the whole run, so
    a long flood scenario will fill it. Read it after `run`, or clear it
    between phases with `reset`.
    """

    link: str
    frames: list[CapturedFrame] = dataclasses.field(default_factory=list)
    at: Adversary | None = None
    """Who is listening, from where. `None` hears everything on the link."""
    missed: int = 0
    """Frames transmitted on the link that a positioned listener failed to
    receive: out of range, lost to noise, jammed or collided. Always zero for
    a tap with no `at`."""

    def reset(self) -> None:
        """Drop everything captured so far — for measuring one phase of a
        scenario without the previous phase's traffic in the total."""
        self.frames.clear()
        self.missed = 0

    def by_source(self, src: wf.PyMac) -> list[CapturedFrame]:
        """Only the frames claiming to come from `src`."""
        return [frame for frame in self.frames if frame.src == src]

    def of_type(self, packet_type: int) -> list[CapturedFrame]:
        """Only the mesh frames with the given BATMAN sub-type
        (`forge.PACKET_OGM` and friends)."""
        return [frame for frame in self.frames if frame.packet_type == packet_type]

    def containing(self, needle: bytes) -> list[CapturedFrame]:
        """Frames whose bytes contain `needle` — how a scenario asks whether
        a payload it sent was readable off the wire."""
        return [frame for frame in self.frames if needle in frame.raw]

    def capture(
        self, t_s: float, raw: bytes, delivered: bool = True
    ) -> CapturedFrame | None:
        """Record one frame and return it, or `None` for one too short to
        have a link header. Called by `Simulation`; a scenario reads, it does
        not write."""
        if len(raw) < LINK_HEADER_LEN:
            return None
        frame = CapturedFrame(
            t_s=t_s,
            link=self.link,
            src=wf.PyMac(raw[6:12]),
            dst=wf.PyMac(raw[0:6]),
            protocol=int.from_bytes(raw[12:14], "big"),
            payload=raw[LINK_HEADER_LEN:],
            raw=raw,
            _delivered=delivered,
        )
        self.frames.append(frame)
        return frame

    def __len__(self) -> int:
        return len(self.frames)
