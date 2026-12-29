"""Shadowing and multipath: why two links of the same length differ, and why
one link comes and goes (design 57).

`FreeSpacePathLoss.noise_sigma_db` redraws each frame's signal independently,
so a link is bad for one frame at a time and never for longer. Real links are
bad for reasons that last:

- **Shadowing** is what stands around the path. It belongs to the *place*: it
  is the same tomorrow, and two spots a few metres apart share most of it.
- **Multipath** is the echoes adding up or cancelling. It belongs to the
  *instant*: moving a quarter of a wavelength, or something nearby moving,
  changes it. Frames sent milliseconds apart meet the same fade.

`Faded` puts both on a radio model. Each is a sum of plane waves drawn once
from a seed, so the fade is a fixed function of the two positions and the time:
it needs no memory of earlier frames, takes nothing from the per-frame random
stream, and gives the same answer in both directions of a link.
"""

from __future__ import annotations

import cmath
import dataclasses
import functools
import math
from random import Random
from statistics import NormalDist, fmean

import wayfinder_py as wf

from .channel import (
    SPEED_OF_LIGHT_M_S,
    ChannelSample,
    FreeSpacePathLoss,
    average_over_noise,
)
from .mobility import Vec3

__all__ = [
    "OPEN_ROAD",
    "OPEN_ROAD_BLOCKED",
    "PRESETS",
    "STREET",
    "STREET_BLOCKED",
    "Faded",
    "Fading",
]

_SHADOW_WAVES = 48
_ECHOES = 16
"""Waves in each sum. Enough that the statistics hold (`test_fading.py`), few
enough that a frame costs about 20 microseconds, half that between radios that
stand still."""

_DEEPEST_FADE = 1e-4
"""Echoes can cancel exactly, and `-inf` dBm is not a signal strength: 40 dB
down is dead for any link here."""

_SHADOW_MEMO_ENTRIES = 4096

_QUANTILES = 32
"""How many equally likely fades `average_delivery` averages over."""


@dataclasses.dataclass(frozen=True)
class Fading:
    """How a place treats radio links. `PRESETS` has measured ones."""

    shadow_sigma_db: float = 4.0
    """Spread of the shadowing around the distance-determined signal, in dB.
    Zero leaves shadowing out."""

    shadow_distance_m: float = 20.0
    """How far one end moves before its shadowing is mostly new: the
    correlation falls as `exp(-moved / shadow_distance_m)` (Gudmundson 1991).
    Movements of both ends multiply (Wang, Tameh and Nix 2008)."""

    rician_k_db: float | None = 7.0
    """Power of the direct path over that of all echoes together, in dB. 7 to
    9 is a clear line of sight. `-math.inf` is no direct path at all
    (Rayleigh fading), where one frame in ten is 10 dB down. `None` leaves
    multipath out, which is right for a frame that lasts longer than a fade
    does, such as a slow LoRa frame between moving radios."""

    scatter_speed_m_s: float = 0.1
    """How fast the surroundings (leaves, people) move, which is what makes a
    link between two parked radios fade. Assumed, not measured: at 2.4 GHz the
    default gives fades of a few tenths of a second."""

    def __post_init__(self) -> None:
        if not self.shadow_sigma_db >= 0.0:
            raise ValueError(f"shadow_sigma_db={self.shadow_sigma_db} is negative")
        if not self.shadow_distance_m > 0.0:
            raise ValueError(f"shadow_distance_m={self.shadow_distance_m} must be > 0")
        if not self.scatter_speed_m_s >= 0.0:
            raise ValueError(f"scatter_speed_m_s={self.scatter_speed_m_s} is negative")
        if self.rician_k_db is not None and math.isnan(self.rician_k_db):
            raise ValueError("rician_k_db is not a number")


OPEN_ROAD = Fading(3.95, 23.3, rician_k_db=7.0)
"""A highway with a clear line of sight. Shadowing as measured between two cars
at 5.6 GHz with antennas 1.5 m up (Abbas et al., arXiv:1203.3370, tables II and
III), the closest published match to vehicle or hand-held radios. The direct
path's share is 3GPP TR 38.901's mean for rural line of sight, which was
measured from a mast."""

OPEN_ROAD_BLOCKED = Fading(6.12, 32.5, rician_k_db=-math.inf)
"""`OPEN_ROAD` with other vehicles in the way, from the same tables. No direct
path is an assumption, the usual one for a blocked link."""

STREET = Fading(4.15, 4.25, rician_k_db=9.0)
"""A city street with a clear line of sight: the same two sources (TR 38.901's
urban street canyon for the direct path's share)."""

STREET_BLOCKED = Fading(6.67, 4.5, rician_k_db=-math.inf)
"""`STREET` with other vehicles in the way."""

PRESETS = {
    "open-road": OPEN_ROAD,
    "open-road-blocked": OPEN_ROAD_BLOCKED,
    "street": STREET,
    "street-blocked": STREET_BLOCKED,
}


_Wave = tuple[float, float, float, float, float, float]
"""A plane wave that is the same from either end of a link. With `a` and `b` its
wave vectors at the two ends (rad/m), the wave plus itself with the ends
swapped is `2 cos((a-b)/2 . (tx-rx)) cos((a+b)/2 . (tx+rx) + phase)`. Held as
the x and y of `(a-b)/2`, the x and y of `(a+b)/2`, the angular frequency
(rad/s) and the phase, so a frame costs two cosines a wave."""


@dataclasses.dataclass(frozen=True)
class Faded:
    """A radio model in a place that fades: `base`, plus the shadowing and
    multipath of `fading`, laid out by `seed`.

    The same seed is the same place, so a rerun with other per-frame dice
    (`Simulation(delivery_seed=...)`) keeps every shadow. Links on different
    bands should take different seeds, or their fades line up.

    Goes innermost, around the radio itself: `TerrainMasked(Faded(radio, ...),
    terrain)`. `base` keeps its own `noise_sigma_db`, which now only stands for
    measurement error; lower it if it was standing in for fading.

    The fade is judged once per frame, from the ground positions of the two
    ends. Height does not change it, so a drone climbing out of the clutter
    keeps its shadows. Every pair fades alike whatever its distance.
    """

    base: FreeSpacePathLoss
    fading: Fading
    seed: int

    _shadows: tuple[_Wave, ...] = dataclasses.field(
        init=False, compare=False, repr=False
    )
    _echoes: tuple[_Wave, ...] = dataclasses.field(
        init=False, compare=False, repr=False
    )
    _memo: dict[tuple[float, float, float, float], float] = dataclasses.field(
        default_factory=dict, init=False, compare=False, repr=False
    )
    """Pure memo of `shadow_db` per pair of ground positions, for the radios
    that stand still."""

    def __post_init__(self) -> None:
        # Two streams, so switching one effect off leaves the other in place.
        rng = Random(f"{self.seed}/shadow")
        object.__setattr__(
            self,
            "_shadows",
            tuple(
                _wave(
                    rng,
                    _shadow_wavenumber(rng, self.fading.shadow_distance_m),
                    _shadow_wavenumber(rng, self.fading.shadow_distance_m),
                    0.0,
                )
                for _ in range(_SHADOW_WAVES if self.fading.shadow_sigma_db else 0)
            ),
        )
        waves: tuple[_Wave, ...] = ()
        if self.fading.rician_k_db is not None:
            rng = Random(f"{self.seed}/multipath")
            k = 2.0 * math.pi * self.freq_hz / SPEED_OF_LIGHT_M_S
            drift = k * self.fading.scatter_speed_m_s
            waves = tuple(
                _wave(rng, k, k, drift * rng.gauss(0.0, 1.0)) for _ in range(_ECHOES)
            )
        object.__setattr__(self, "_echoes", waves)

    @property
    def freq_hz(self) -> float:
        """The base radio's, which multipath and any terrain around this need."""
        return self.base.freq_hz

    @property
    def max_range_m(self) -> float | None:
        """The base radio's hard cutoff, which no fade stretches."""
        return self.base.max_range_m

    def quality(self, rssi_dbm: float) -> int:
        return self.base.quality(rssi_dbm)

    def delivery_probability(self, rssi_dbm: float) -> float:
        return self.base.delivery_probability(rssi_dbm)

    def shadow_db(self, tx: Vec3, rx: Vec3) -> float:
        """What stands around this path adds to the signal, in dB (often
        negative). The same at any time."""
        if not self._shadows:
            return 0.0
        key = (tx.x, tx.y, rx.x, rx.y)
        db = self._memo.get(key)
        if db is None:
            dx, dy = tx.x - rx.x, tx.y - rx.y
            sx, sy = tx.x + rx.x, tx.y + rx.y
            both = 0.0
            for ux, uy, vx, vy, _, phase in self._shadows:
                both += math.cos(ux * dx + uy * dy) * math.cos(
                    vx * sx + vy * sy + phase
                )
            # A wave and its swapped self are independent for ends far apart
            # and alike for ends close together, which would double the
            # spread, so it is divided out exactly.
            apart = math.hypot(tx.x - rx.x, tx.y - rx.y)
            alike = math.exp(-2.0 * apart / self.fading.shadow_distance_m)
            scale = math.sqrt(1.0 / (_SHADOW_WAVES * (1.0 + alike)))
            db = self.fading.shadow_sigma_db * scale * 2.0 * both
            if len(self._memo) >= _SHADOW_MEMO_ENTRIES:
                self._memo.clear()
            self._memo[key] = db
        return db

    def multipath_db(self, tx: Vec3, rx: Vec3, t_s: float) -> float:
        """What the echoes add to the signal at this instant, in dB. The
        power averages to no change over time or a drive."""
        if self.fading.rician_k_db is None:
            return 0.0
        dx, dy = tx.x - rx.x, tx.y - rx.y
        sx, sy = tx.x + rx.x, tx.y + rx.y
        echoes = 0j
        for ux, uy, vx, vy, omega, phase in self._echoes:
            echoes += cmath.rect(
                math.cos(ux * dx + uy * dy), vx * sx + vy * sy + omega * t_s + phase
            )
        k = 10.0 ** (self.fading.rician_k_db / 10.0)
        turn = 2.0 * math.pi * self.freq_hz / SPEED_OF_LIGHT_M_S * tx.distance_to(rx)
        signal = cmath.rect(math.sqrt(k / (1.0 + k)), turn)
        signal += echoes * math.sqrt(2.0 / (_ECHOES * (1.0 + k)))
        power = signal.real**2 + signal.imag**2
        return 10.0 * math.log10(max(power, _DEEPEST_FADE))

    def average_delivery(self, tx: Vec3, rx: Vec3, change_db: float = 0.0) -> float:
        """The share of many frames this path delivers: its shadowing kept,
        multipath and `base`'s per-frame noise averaged over. What a
        planner with a map would use, where `evaluate` answers for one frame.
        `change_db` comes off every fade alike: a ridge in front of the radio
        (`channel.Averaging`)."""
        return self._average(tx, rx, change_db, self.base.noise_sigma_db)

    def noiseless_delivery(self, tx: Vec3, rx: Vec3) -> float:
        """`average_delivery` with `base`'s per-frame noise left out: the map
        `randomise.draw_field` checks a field is connected on."""
        return self._average(tx, rx, 0.0, 0.0)

    def _average(
        self, tx: Vec3, rx: Vec3, change_db: float, noise_sigma_db: float
    ) -> float:
        distance_m = tx.distance_to(rx)
        if self.max_range_m is not None and distance_m > self.max_range_m:
            return 0.0
        mean_dbm = (
            self.base.mean_rssi_dbm(distance_m) + self.shadow_db(tx, rx) + change_db
        )
        fades = _fade_quantiles_db(self.fading.rician_k_db)
        return sum(
            average_over_noise(self.delivery_probability, mean_dbm + f, noise_sigma_db)
            for f in fades
        ) / len(fades)

    def evaluate(self, tx: Vec3, rx: Vec3, t_s: float, rng: Random) -> ChannelSample:
        sample = self.base.evaluate(tx, rx, t_s, rng)
        if sample.delivery_probability == 0.0:
            return sample  # out of the radio's reach: nothing there to fade
        rssi_dbm = sample.metrics.rssi_dbm
        assert rssi_dbm is not None  # `FreeSpacePathLoss` always reports one
        change_db = self.shadow_db(tx, rx) + self.multipath_db(tx, rx, t_s)
        # `rssi_dbm` is already rounded to a whole dB, as for `TerrainMasked`.
        faded_dbm = rssi_dbm + change_db
        return ChannelSample(
            metrics=wf.PyLinkMetrics(
                rssi_dbm=round(faded_dbm),
                quality=self.quality(faded_dbm),
            ),
            delivery_probability=self.delivery_probability(faded_dbm),
            latency_ms=sample.latency_ms,
        )


def _wave(rng: Random, k_tx: float, k_rx: float, omega: float) -> _Wave:
    """A plane wave arriving from its own random direction at each end."""
    a, b, phase = (rng.uniform(0.0, 2.0 * math.pi) for _ in range(3))
    ax, ay = k_tx * math.cos(a), k_tx * math.sin(a)
    bx, by = k_rx * math.cos(b), k_rx * math.sin(b)
    return ((ax - bx) / 2, (ay - by) / 2, (ax + bx) / 2, (ay + by) / 2, omega, phase)


def _shadow_wavenumber(rng: Random, distance_m: float) -> float:
    """A wavenumber from the spectrum of a plane whose correlation is
    `exp(-d / distance_m)`: density `k / (1 / distance_m^2 + k^2)^(3/2)`, whose
    distribution inverts in closed form."""
    rest = 1.0 - rng.random()  # in (0, 1]
    return math.sqrt(1.0 / (rest * rest) - 1.0) / distance_m


@functools.lru_cache(maxsize=64)
def _fade_quantiles_db(k_db: float | None) -> tuple[float, ...]:
    """Equally likely multipath fades for a direct path `k_db` over its echoes:
    the two Gaussian halves of the echo sum, each cut into equal shares."""
    if k_db is None:
        return (0.0,)
    k = 10.0 ** (k_db / 10.0)
    normal = NormalDist(0.0, math.sqrt(0.5 / (1.0 + k)))
    shares = 32
    parts = [normal.inv_cdf((i + 0.5) / shares) for i in range(shares)]
    direct = math.sqrt(k / (1.0 + k))
    powers = sorted((direct + x) ** 2 + y * y for x in parts for y in parts)
    each = len(powers) // _QUANTILES
    return tuple(
        10.0 * math.log10(max(fmean(powers[i : i + each]), _DEEPEST_FADE))
        for i in range(0, len(powers), each)
    )
