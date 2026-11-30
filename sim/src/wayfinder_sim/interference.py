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

It does not model a reactive jammer (one that keys up only on hearing a
preamble) or a protocol-aware one; both would sit behind the same
`received_dbm` and `overlaps`.
"""

from __future__ import annotations

import dataclasses
import math

from .channel import FreeSpacePathLoss
from .mobility import Mobility, Vec3

__all__ = ["DEFAULT_CAPTURE_DB", "Jammer", "sum_dbm"]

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


def sum_dbm(levels_dbm) -> float | None:
    """Power sum of `levels_dbm`, in dBm; `None` for nothing at all."""
    total_mw = sum(10.0 ** (level / 10.0) for level in levels_dbm)
    return 10.0 * math.log10(total_mw) if total_mw > 0 else None
