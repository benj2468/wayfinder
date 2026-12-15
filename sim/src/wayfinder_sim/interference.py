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

Either kind can be partial-band. A jammer with a `band` spreads its power
evenly over that span, and a link with a `band` (`Link.band`) takes in only
what falls inside it, so the share of the jammer's power counted against a
reception is `in_band_fraction`: the overlap of the two bands over the
jammer's width. Concentrated on one 125 kHz channel, all of it lands there;
spread over the 26 MHz 902-928 MHz band, 1/208 (-23 dB) of it does; off the
channel, none does, and a reactive jammer off the channel hears nothing
either. A jammer or a link with no `band` couples fully, which is how every
jammer behaved before bands existed. The passband is taken as a brick wall:
a real receiver's filter skirts and a jammer's spectral mask leak a little
past the edges, which is not modelled.

A protocol-aware jammer (one that picks which frames to react to by their
contents) is not modelled.
"""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Callable

from .channel import FreeSpacePathLoss
from .mobility import Mobility, Vec3

__all__ = [
    "DEFAULT_CAPTURE_DB",
    "Jammer",
    "Reaction",
    "ReactiveJammer",
    "in_band_fraction",
    "sum_dbm",
]

DEFAULT_CAPTURE_DB = 6.0
"""Signal-to-interference margin a reception needs on a link with no
`Medium` to supply its own `capture_db`."""


Band = tuple[float, float]
"""A frequency span `(low_hz, high_hz)`."""


def validate_band(band: Band | None, what: str) -> None:
    """Refuse a `band` that is not a span of positive frequencies with
    `low_hz < high_hz`; `what` names its owner in the message."""
    if band is None:
        return
    low_hz, high_hz = band
    if not 0.0 < low_hz < high_hz:
        raise ValueError(f"{what}: band {band} needs 0 < low_hz < high_hz")


def in_band_fraction(jammer_band: Band | None, rx_band: Band | None) -> float:
    """The share of a jammer's power, spread evenly over `jammer_band`, that
    lands inside a receiver's `rx_band`: their overlap over the jammer's
    width, in 0..1. Either band unstated (`None`) counts every milliwatt."""
    if jammer_band is None or rx_band is None:
        return 1.0
    overlap_hz = min(jammer_band[1], rx_band[1]) - max(jammer_band[0], rx_band[0])
    if overlap_hz <= 0.0:
        return 0.0
    return overlap_hz / (jammer_band[1] - jammer_band[0])


def _check_band(name: str, freq_hz: float, band: Band | None) -> Band | None:
    if band is None:
        return None
    band = (float(band[0]), float(band[1]))
    validate_band(band, f"jammer {name!r}")
    if not band[0] <= freq_hz <= band[1]:
        # Its path loss is evaluated at `freq_hz`.
        raise ValueError(
            f"jammer {name!r}: freq_hz {freq_hz} lies outside its band {band}"
        )
    return band


# Ported to the browser sandbox's engine (`libs/wayfinder-sandbox/src/radio.rs`'s `Jam`,
# design 42 §5): a change to this model is a change to the pair, and the
# sandbox's scenario files are read here by `wayfinder_sim.sandbox`.
@dataclasses.dataclass(frozen=True)
class Jammer:
    """A noise source. `links` names the links it reaches (`None`: all of
    them — a wideband jammer); `active` is the `(start_s, end_s)` window it
    transmits in (`None`: always). `pulse`, when set, is `(period_s, on_s)`:
    inside the window it transmits for the first `on_s` of every `period_s`,
    with periods counted from the window's start (from 0 with no window).
    `band`, when set, is the `(low_hz, high_hz)` span it spreads its power
    over, which must hold `freq_hz` (its path loss is evaluated there); see
    `in_band_fraction` for how much of it a link then takes in. `None`
    counts all of its power on every link it reaches."""

    name: str
    mobility: Mobility
    power_dbm: float
    freq_hz: float = 2.4e9
    links: tuple[str, ...] | None = None
    active: tuple[float, float] | None = None
    pulse: tuple[float, float] | None = None
    band: Band | None = None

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
        object.__setattr__(
            self, "band", _check_band(self.name, self.freq_hz, self.band)
        )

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

    def when_on_for(self, start_s: float, on_s: float) -> float:
        """The instant by which it has transmitted for `on_s` since `start_s`:
        the inverse of `on_time_s`, so `on_time_s(start_s, when_on_for(start_s,
        on_s)) == on_s`. The earliest such instant, so a whole number of pulses
        ends at the last one's end, not at the next one's start. `math.inf`
        when its window closes first. This is what an energy budget priced on
        time on runs out at."""
        if on_s < 0.0:
            raise ValueError("on_s must not be negative")
        if self.active is not None:
            start_s = max(start_s, self.active[0])
        window_end_s = math.inf if self.active is None else self.active[1]
        if on_s == 0.0:
            return start_s
        if self.pulse is None:
            t_s = start_s + on_s
        else:
            period_s, pulse_on_s = self.pulse
            periods, into_s = divmod(start_s - self._phase_s, period_s)
            # Time on in [phase, t) at the target, then which pulse holds it.
            target_s = periods * pulse_on_s + min(pulse_on_s, into_s) + on_s
            pulses = target_s / pulse_on_s
            # A whole number of pulses can divide out a hair above its integer
            # (`0.07 / 0.01` is `7.000000000000001`); rounding that up would
            # skip to the next pulse's start rather than end at the last one's.
            whole = round(pulses)
            pulses = whole if math.isclose(pulses, whole, rel_tol=1e-9) else pulses
            k = math.ceil(pulses) - 1
            t_s = self._phase_s + k * period_s + (target_s - k * pulse_on_s)
        return t_s if t_s <= window_end_s else math.inf

    def energy_j(self, start_s: float, end_s: float) -> float:
        """Energy it radiates within `[start_s, end_s)`, in joules: its
        `power_dbm` times `on_time_s`. Radiated, not drawn from a supply —
        a real transmitter's efficiency would scale every jammer alike."""
        return 10.0 ** (self.power_dbm / 10.0) / 1000.0 * self.on_time_s(start_s, end_s)

    def reaches(self, link: str) -> bool:
        """Whether it targets `link`."""
        return self.links is None or link in self.links

    def in_band_fraction(self, rx_band: Band | None) -> float:
        """The share of its power a receiver listening on `rx_band` takes in
        (see the module function)."""
        return in_band_fraction(self.band, rx_band)

    def received_dbm(self, rx: Vec3, t_s: float) -> float:
        """Its power arriving at `rx`, ignoring whether it is active."""
        distance = self.mobility.position(t_s).distance_to(rx)
        return self.power_dbm - FreeSpacePathLoss(freq_hz=self.freq_hz).path_loss_db(
            distance
        )


@dataclasses.dataclass(frozen=True)
class Reaction:
    """How a reactive jammer keys up, as `ReactiveJammer`'s fields of the same
    names: `reaction_s` after hearing a frame at `sense_dbm` or stronger, for
    `hold_s`. Passed to `Simulation.jam` to make an adversary's jammer
    reactive."""

    reaction_s: float = 0.001
    hold_s: float = 0.010
    sense_dbm: float = -100.0

    def __post_init__(self) -> None:
        if not self.reaction_s >= 0.0:
            raise ValueError("reaction_s must not be negative")
        if not self.hold_s > 0.0:
            raise ValueError("hold_s must be positive")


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
    is not modelled there, so a burst could deny nothing. With a `band`
    (as for `Jammer`) it listens only there: a frame on a link whose band
    does not overlap it is never heard.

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
    band: Band | None = None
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
        self.band = _check_band(self.name, self.freq_hz, self.band)

    @property
    def triggers(self) -> int:
        """How many frames have keyed it up."""
        return len(self.bursts)

    def hear(
        self,
        t_s: float,
        heard_dbm: float,
        can_afford: Callable[[float], bool] | None = None,
    ) -> bool:
        """A frame starting at `t_s` reaches it at `heard_dbm`; returns whether
        that keyed it up. Calls must come in time order.

        `can_afford`, when given, is asked whether the burst the frame would
        set off (its length in seconds, after any cut at the end of `active`)
        may be paid for. A burst it refuses is not fired, nor any part of it,
        and the jammer goes on listening as if it had not heard the frame."""
        if self.active is not None and not self.active[0] <= t_s < self.active[1]:
            return False
        if heard_dbm < self.sense_dbm or t_s < self._busy_until_s:
            return False
        start_s = t_s + self.reaction_s
        end_s = start_s + self.hold_s
        busy_until_s = end_s
        if self.active is not None:
            end_s = min(end_s, self.active[1])
        if can_afford is not None and not can_afford(max(0.0, end_s - start_s)):
            return False
        self._busy_until_s = busy_until_s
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

    def in_band_fraction(self, rx_band: Band | None) -> float:
        """The share of its power a receiver listening on `rx_band` takes in
        (see the module function); zero means it does not hear that band
        either."""
        return in_band_fraction(self.band, rx_band)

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
