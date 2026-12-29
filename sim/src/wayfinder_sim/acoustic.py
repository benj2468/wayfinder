"""An underwater acoustic channel: what replaces a radio under water, where
radio waves die within metres.

Three things about sound decide how a mesh behaves down there, and
`AcousticChannel` models all three:

- it is **slow to travel**, about 1.5 km/s, so a frame is in the water for
  seconds. Two frames sent at the same time may not meet at a receiver, and two
  sent seconds apart may. On a `Medium` link the engine judges collisions,
  half-duplex and carrier sense when the sound arrives, not when it was sent;
- it is **absorbed more the higher its pitch** (Thorp's formula), on top of
  spreading out;
- the sea is **noisy**, more so at a low pitch.

The rest of a modem is its bit rate and preamble, given to the link's `Medium`
as for any radio: `Medium(FixedRate(bitrate_bps, overhead_bytes))`.

Not modelled: echoes off the surface and the bottom, layers of water that bend
sound, Doppler shift, and waves or ships making the sea louder. Real links are
worse and less steady than these. Wayfinder has no driver for an acoustic modem
either, so a run on this channel shows how the routing would cope with such a
link, not something that can be deployed today.

The loss and noise formulas are those of M. Stojanovic, "On the relationship
between capacity and distance in an underwater acoustic communication channel"
(2007), equations 1, 3 and 7.
"""

from __future__ import annotations

import dataclasses
import math
from random import Random

import wayfinder_py as wf

from .channel import ChannelSample, average_over_noise
from .mobility import Vec3

__all__ = ["SOUND_SPEED_M_S", "AcousticChannel", "absorption_db_per_km"]

SOUND_SPEED_M_S = 1500.0
"""The usual round figure for sea water. The real one varies by a few percent
with temperature, salt and depth."""


def absorption_db_per_km(freq_khz: float) -> float:
    """Thorp's formula: how much sea water absorbs of a tone, in dB per km.
    Good above a few hundred hertz."""
    f2 = freq_khz**2
    return 0.11 * f2 / (1 + f2) + 44 * f2 / (4100 + f2) + 2.75e-4 * f2 + 0.003


@dataclasses.dataclass(frozen=True)
class AcousticChannel:
    """Sound between two points under water, judged by its signal-to-noise
    ratio.

    The defaults stand for a mid-range modem on 18-34 kHz. The band, and the
    3.5 km its maker rates it for, are those of the EvoLogics S2C R 18/34. The
    source level and the SNR it needs are not published, so they are assumed,
    chosen so that half the frames are lost at about that range.

    The level a frame arrives at is reported in `LinkMetrics.rssi_dbm`, in dB
    above the noise and not in dBm. That is all the capture rule needs, since
    it compares frames with each other. A jammer's dBm would mean nothing
    beside it, so do not point one at an acoustic link."""

    freq_khz: float = 26.0
    """The middle of the band, where absorption and noise are evaluated."""
    bandwidth_khz: float = 16.0
    source_level_db: float = 170.0
    """How loud the modem is, in dB re 1 uPa at 1 m."""
    spreading: float = 2.0
    """How the sound spreads: 2 in open water, 1 when the surface and bottom
    keep it in, 1.5 as the usual compromise. 2 loses the most."""
    snr_needed_db: float = 10.0
    """The SNR at which half the frames arrive."""
    delivery_steepness: float = 1.0
    """How sharp the change from received to lost is, in 1/dB."""
    noise_sigma_db: float = 1.5
    """How much the SNR varies from one frame to the next."""

    def path_loss_db(self, distance_m: float) -> float:
        """Spreading plus absorption over `distance_m`, relative to 1 m."""
        d = max(distance_m, 1.0)
        return (
            self.spreading * 10 * math.log10(d)
            + absorption_db_per_km(self.freq_khz) * d / 1000.0
        )

    def noise_db(self) -> float:
        """The sea's own noise over the modem's band, in dB re 1 uPa."""
        density_db = 50.0 - 18.0 * math.log10(self.freq_khz)
        return density_db + 10 * math.log10(self.bandwidth_khz * 1000.0)

    def mean_snr_db(self, distance_m: float) -> float:
        """The SNR at `distance_m` without the per-frame variation."""
        return self.source_level_db - self.path_loss_db(distance_m) - self.noise_db()

    def quality(self, snr_db: float) -> int:
        """The 0-255 figure the router ranks links by: 0 with no signal above
        the noise, 255 at twice the SNR needed."""
        return round(max(0.0, min(1.0, snr_db / (2 * self.snr_needed_db))) * 255)

    def delivery_probability(self, snr_db: float) -> float:
        """The share of frames at this SNR that arrive, when nothing collides."""
        exponent = -self.delivery_steepness * (snr_db - self.snr_needed_db)
        return 1.0 / (1.0 + math.exp(min(exponent, 700.0)))

    def average_delivery(self, tx: Vec3, rx: Vec3, change_db: float = 0.0) -> float:
        """Delivery around the mean SNR, `change_db` added, with the per-frame
        noise averaged over (`channel.Averaging`)."""
        return average_over_noise(
            self.delivery_probability,
            self.mean_snr_db(tx.distance_to(rx)) + change_db,
            self.noise_sigma_db,
        )

    def evaluate(self, tx: Vec3, rx: Vec3, t_s: float, rng: Random) -> ChannelSample:
        """One frame's fate, with the sound's travel time as its latency."""
        distance_m = tx.distance_to(rx)
        snr_db = self.mean_snr_db(distance_m) + rng.gauss(0.0, self.noise_sigma_db)
        return ChannelSample(
            metrics=wf.PyLinkMetrics(
                rssi_dbm=round(snr_db),
                snr_db=round(snr_db),
                quality=self.quality(snr_db),
            ),
            delivery_probability=self.delivery_probability(snr_db),
            latency_ms=distance_m / SOUND_SPEED_M_S * 1000.0,
        )
