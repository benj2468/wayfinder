"""Interference sources: transmitters that carry nothing and cost everyone.

A `Jammer` radiates `power_dbm` from wherever its `Mobility` puts it, and its
signal reaches every receiver on the links it targets through free-space
loss at its own frequency. A reception then has to beat the *sum* of that
interference — plus, on a contended `Medium`, every frame overlapping it — by
the capture margin to survive. That is the signal-to-interference test real
receivers apply, and it is what makes jamming a function of geometry: a
jammer beside one node silences it while a node across the valley, hearing a
strong neighbour, barely notices.

This models a noise jammer, on whenever its `active` window says so, either
continuously or in pulses (`pulse=(period_s, on_s)`). A pulsed jammer is the
cheap attack on long frames: a reception is lost if *any* part of it meets
interference, so on a contended `Medium` link pulses spaced closer than a
frame's airtime deny every frame a continuous jammer would, for
`on_s / period_s` of the energy. An uncontended link gives a frame no airtime
(the jammer is queried at the arrival instant), so there a pulsed jammer
denies only the frames that arrive inside a pulse, about `on_s / period_s` of
them. `energy_j`
prices either, so scenarios can report attacker energy per denied packet.

A `ReactiveJammer` keys up only on hearing a frame start on a link it
targets: `reaction_s` later, for `hold_s`. It sits behind the same
`received_dbm` and `overlaps`, so a reception is judged against it exactly as
against any other jammer. What it buys is energy: it radiates only when there
is traffic, so against frames whose airtime outlasts its reaction it denies as
much as a continuous jammer for a small fraction of the energy. What it cannot
do is catch a frame shorter than its reaction, and on an uncontended link (no
airtime) that is every frame: it only hits whatever arrives during the burst
an earlier frame set off.

A protocol-aware jammer (one that picks which frames to react to by their
contents) is not modelled.
"""

from __future__ import annotations

import dataclasses
import math

from .channel import FreeSpacePathLoss
from .mobility import Mobility, Vec3

__all__ = ["DEFAULT_CAPTURE_DB", "Jammer", "ReactiveJammer", "sum_dbm"]

DEFAULT_CAPTURE_DB = 6.0
"""Signal-to-interference margin a reception needs on a link with no
`Medium` to supply its own `capture_db`."""


@dataclasses.dataclass(frozen=True)
class Jammer:
    """A noise source. `links` names the links it reaches (`None`: all of
    them — a wideband jammer); `active` is the `(start_s, end_s)` window it
    transmits in (`None`: always). `pulse`, when set, is `(period_s, on_s)`:
    inside the window it transmits for the first `on_s` of every `period_s`,
    with periods counted from the window's start (from 0 with no window)."""

    name: str
    mobility: Mobility
    power_dbm: float
    freq_hz: float = 2.4e9
    links: tuple[str, ...] | None = None
    active: tuple[float, float] | None = None
    pulse: tuple[float, float] | None = None

    def __post_init__(self) -> None:
        if self.pulse is not None:
            period_s, on_s = self.pulse
            if not 0.0 < on_s < period_s:
                raise ValueError(
                    f"jammer {self.name!r}: pulse {self.pulse} needs "
                    "0 < on_s < period_s (on_s == period_s is continuous)"
                )
        if self.active is not None and not self.active[0] < self.active[1]:
            raise ValueError(
                f"jammer {self.name!r}: active window {self.active} is empty"
            )
        if isinstance(self.links, str):
            # A bare string would be matched as a substring by `in`.
            raise TypeError(
                f"jammer {self.name!r}: links must be a tuple of names, not a str"
            )
        if self.links is not None:
            object.__setattr__(self, "links", tuple(self.links))

    @property
    def _phase_s(self) -> float:
        """Where its pulse periods are counted from."""
        return self.active[0] if self.active is not None else 0.0

    def _in_window(self, t_s: float) -> bool:
        return self.active is None or self.active[0] <= t_s < self.active[1]

    def is_active(self, t_s: float) -> bool:
        """Whether it is transmitting at `t_s`."""
        if not self._in_window(t_s):
            return False
        if self.pulse is None:
            return True
        period_s, on_s = self.pulse
        return (t_s - self._phase_s) % period_s < on_s

    def overlaps(self, start_s: float, end_s: float) -> bool:
        """Whether it transmits at any point in `[start_s, end_s]` — the same
        half-open `[start, end)` window `is_active` uses, so an instant query
        (`start_s == end_s`) agrees with it."""
        if self.active is not None and not (
            self.active[0] <= end_s and self.active[1] > start_s
        ):
            return False
        if self.pulse is None:
            return True
        period_s, on_s = self.pulse
        first_s = start_s if self.active is None else max(start_s, self.active[0])
        k = math.floor((first_s - self._phase_s) / period_s)
        pulse_start_s = self._phase_s + k * period_s
        if first_s < pulse_start_s + on_s:
            return True  # `first_s` falls inside pulse `k`
        # Otherwise the interval has to reach the next pulse, inside the window.
        next_s = pulse_start_s + period_s
        return next_s <= end_s and self._in_window(next_s)

    def on_time_s(self, start_s: float, end_s: float) -> float:
        """How long, in seconds, it transmits within `[start_s, end_s)`."""
        if end_s < start_s:
            raise ValueError(f"interval [{start_s}, {end_s}) is reversed")
        if self.active is not None:
            start_s = max(start_s, self.active[0])
            end_s = min(end_s, self.active[1])
        if end_s <= start_s:
            return 0.0
        if self.pulse is None:
            return end_s - start_s
        period_s, on_s = self.pulse

        def on_since_phase(t_s: float) -> float:
            # Time on in [phase, t_s): whole periods, plus the current one's head.
            periods, into_s = divmod(t_s - self._phase_s, period_s)
            return periods * on_s + min(on_s, into_s)

        return on_since_phase(end_s) - on_since_phase(start_s)

    def energy_j(self, start_s: float, end_s: float) -> float:
        """Energy it radiates within `[start_s, end_s)`, in joules: its
        `power_dbm` times `on_time_s`. Radiated, not drawn from a supply —
        a real transmitter's efficiency would scale every jammer alike."""
        return 10.0 ** (self.power_dbm / 10.0) / 1000.0 * self.on_time_s(start_s, end_s)

    def reaches(self, link: str) -> bool:
        """Whether it targets `link`."""
        return self.links is None or link in self.links

    def received_dbm(self, rx: Vec3, t_s: float) -> float:
        """Its power arriving at `rx`, ignoring whether it is active."""
        distance = self.mobility.position(t_s).distance_to(rx)
        return self.power_dbm - FreeSpacePathLoss(freq_hz=self.freq_hz).path_loss_db(
            distance
        )


@dataclasses.dataclass
class ReactiveJammer:
    """A noise source that transmits only after hearing a frame.

    A frame on a link in `links` (`None`: any link) that reaches the jammer at
    `sense_dbm` or stronger, starting inside `active` (`None`: always), keys
    it up `reaction_s` after the frame starts, for `hold_s`. It cannot listen
    through its own noise, and a frame heard between a trigger and the end of
    its burst would only key it up for the burst it is already committed to,
    so from a trigger until its burst ends it hears nothing: one burst per
    trigger, never extended. A burst is cut at the end of `active`. A frame
    on a channel that reports no RSSI (`PerfectWire`) is never heard: jamming
    is not modelled there, so a burst could deny nothing.

    Unlike a `Jammer` it carries state, the bursts it has fired (`bursts`,
    filled by the `Simulation` calling `hear`), so one instance serves one
    simulation: `Simulation.add_jammer` refuses one that has already fired.

    `sense_dbm` defaults to -100 dBm, the floor of `FreeSpacePathLoss`'s
    usable range: a jammer built from the same radio hears what a member
    would. `reaction_s` is the time to detect a preamble and switch to
    transmit; a millisecond is the order the published reactive jammers built
    on software-defined radios reach.
    """

    name: str
    mobility: Mobility
    power_dbm: float
    freq_hz: float = 2.4e9
    links: tuple[str, ...] | None = None
    active: tuple[float, float] | None = None
    sense_dbm: float = -100.0
    reaction_s: float = 0.001
    hold_s: float = 0.010
    bursts: list[tuple[float, float]] = dataclasses.field(
        default_factory=list, init=False
    )
    """`[start_s, end_s)` of every burst so far, in time order."""
    _busy_until_s: float = dataclasses.field(default=-math.inf, init=False, repr=False)
    """Until when it hears nothing: the end of its last burst, uncut."""

    def __post_init__(self) -> None:
        if self.reaction_s < 0.0:
            raise ValueError(f"jammer {self.name!r}: reaction_s must not be negative")
        if not self.hold_s > 0.0:
            raise ValueError(f"jammer {self.name!r}: hold_s must be positive")
        if self.active is not None and not self.active[0] < self.active[1]:
            raise ValueError(
                f"jammer {self.name!r}: active window {self.active} is empty"
            )
        if isinstance(self.links, str):
            raise TypeError(
                f"jammer {self.name!r}: links must be a tuple of names, not a str"
            )
        if self.links is not None:
            self.links = tuple(self.links)

    @property
    def triggers(self) -> int:
        """How many frames have keyed it up."""
        return len(self.bursts)

    def hear(self, t_s: float, heard_dbm: float) -> bool:
        """A frame starting at `t_s` reaches it at `heard_dbm`; returns whether
        that keyed it up. Calls must come in time order."""
        if self.active is not None and not self.active[0] <= t_s < self.active[1]:
            return False
        if heard_dbm < self.sense_dbm or t_s < self._busy_until_s:
            return False
        start_s = t_s + self.reaction_s
        end_s = start_s + self.hold_s
        self._busy_until_s = end_s
        if self.active is not None:
            end_s = min(end_s, self.active[1])
        # Still counted when the window closes before it keys up: it heard
        # the frame and committed to the burst.
        self.bursts.append((start_s, max(start_s, end_s)))
        return True

    def is_active(self, t_s: float) -> bool:
        """Whether it is transmitting at `t_s`."""
        return any(start <= t_s < end for start, end in self.bursts)

    def overlaps(self, start_s: float, end_s: float) -> bool:
        """Whether it transmits at any point in `[start_s, end_s]`, with an
        instant query agreeing with `is_active` as `Jammer.overlaps` does."""
        if start_s == end_s:
            return self.is_active(start_s)
        return any(
            start < end and start <= end_s and end > start_s
            for start, end in self.bursts
        )

    def on_time_s(self, start_s: float, end_s: float) -> float:
        """How long, in seconds, it transmits within `[start_s, end_s)`."""
        if end_s < start_s:
            raise ValueError(f"interval [{start_s}, {end_s}) is reversed")
        return sum(
            max(0.0, min(end, end_s) - max(start, start_s))
            for start, end in self.bursts
        )

    def energy_j(self, start_s: float, end_s: float) -> float:
        """Energy it radiates within `[start_s, end_s)`, in joules, as for
        `Jammer.energy_j`."""
        return 10.0 ** (self.power_dbm / 10.0) / 1000.0 * self.on_time_s(start_s, end_s)

    def reaches(self, link: str) -> bool:
        """Whether it targets (and listens on) `link`."""
        return self.links is None or link in self.links

    def received_dbm(self, rx: Vec3, t_s: float) -> float:
        """Its power arriving at `rx`, ignoring whether it is active."""
        distance = self.mobility.position(t_s).distance_to(rx)
        return self.power_dbm - FreeSpacePathLoss(freq_hz=self.freq_hz).path_loss_db(
            distance
        )


def sum_dbm(levels_dbm) -> float | None:
    """Power sum of `levels_dbm`, in dBm; `None` for nothing at all."""
    total_mw = sum(10.0 ** (level / 10.0) for level in levels_dbm)
    return 10.0 * math.log10(total_mw) if total_mw > 0 else None
