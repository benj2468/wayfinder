"""Frequency hopping: a link that retunes to a new channel every dwell.

A `Hopping` link spends `dwell_s` on each channel of a pseudo-random
sequence over its hop set, then moves to the next. The sequence is a fixed
permutation of the channels, drawn from `seed` and repeated, so each cycle of
`len(channels)` dwells uses every channel once (the equal use FCC 15.247
asks of a hopping system) and never stays on one channel across a hop.

What it changes is jamming, and only that. A frame is sent on the channel in
use when it starts (`band_at`), and a jammer couples into it through that
channel's passband (`interference.in_band_fraction`). A jammer parked on one
channel therefore hits about 1/N of the frames over N channels; one spread
over the whole hop set hits all of them, with its power divided by the
span's width over a channel's. Hopping does not beat a full-band jammer: it
makes one cost more. A link's path loss still comes from its `channel`,
evaluated at that channel's one frequency: across 902-928 MHz free-space
loss varies by about 0.25 dB, which is not modelled.

What is not modelled is the hard part of hopping on a mesh (roadmap,
"Frequency hopping"): time sync and rendezvous. Every member knows the
sequence and the clock, so all of them hop in perfect step, and a node never
misses a frame by listening on the wrong channel. A frame on a contended
`Medium` that runs past the end of its dwell stays on the channel it started
on; a real slotted hopper would not start a frame it cannot finish in the
slot, which is not modelled either.
"""

from __future__ import annotations

import dataclasses
import itertools
import math
from random import Random

from .interference import Band, validate_band

__all__ = ["Hopping"]


@dataclasses.dataclass(frozen=True)
class Hopping:
    """A hop set and the schedule a link follows over it. `channels` are the
    `(low_hz, high_hz)` passbands it hops between, at least two and none
    overlapping another (a jammer on one channel must not land on two).
    `dwell_s` is how long it stays on each, counted from t = 0. `seed`
    draws the order: the same seed gives the same sequence, which is what
    lets every member of the link share it."""

    channels: tuple[Band, ...]
    dwell_s: float
    seed: int = 0
    _order: tuple[int, ...] = dataclasses.field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        channels = tuple((float(lo), float(hi)) for lo, hi in self.channels)
        if len(channels) < 2:
            raise ValueError(f"hopping needs at least two channels, got {channels}")
        for i, band in enumerate(channels):
            validate_band(band, f"hop channel {i}")
        ordered = sorted(channels)
        for (_, high), (low, _) in itertools.pairwise(ordered):
            if low < high:
                raise ValueError(f"hop channels overlap: {channels}")
        if not self.dwell_s > 0.0:
            raise ValueError(f"hopping: dwell_s {self.dwell_s} must be positive")
        order = list(range(len(channels)))
        Random(f"hopping:{self.seed}").shuffle(order)
        object.__setattr__(self, "channels", channels)
        object.__setattr__(self, "_order", tuple(order))

    @classmethod
    def evenly_spaced(
        cls,
        span: Band,
        *,
        count: int,
        width_hz: float,
        dwell_s: float,
        seed: int = 0,
    ) -> Hopping:
        """`count` channels of `width_hz` each, centred evenly across `span`
        (the n-th at `low + (n + 1/2) * spacing`, spacing being the span's
        width over `count`). For example 64 channels of 125 kHz over
        902-928 MHz, the US LoRaWAN uplink plan's shape. Raises if a channel
        is wider than its spacing, since then neighbours would overlap."""
        validate_band(span, "hopping span")
        if count < 2:
            raise ValueError(f"hopping needs at least two channels, got {count}")
        spacing_hz = (span[1] - span[0]) / count
        if not 0.0 < width_hz <= spacing_hz:
            raise ValueError(
                f"hopping: width_hz {width_hz} must be in (0, {spacing_hz}], "
                f"the spacing of {count} channels over {span}"
            )
        centres = [span[0] + (n + 0.5) * spacing_hz for n in range(count)]
        return cls(
            channels=tuple((c - width_hz / 2.0, c + width_hz / 2.0) for c in centres),
            dwell_s=dwell_s,
            seed=seed,
        )

    def channel_index(self, t_s: float) -> int:
        """Index into `channels` of the one in use at `t_s`."""
        slot = math.floor(t_s / self.dwell_s)
        return self._order[slot % len(self._order)]

    def band_at(self, t_s: float) -> Band:
        """The passband in use at `t_s`."""
        return self.channels[self.channel_index(t_s)]
