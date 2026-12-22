"""A shared radio medium: the cost of being on the air.

A `Channel` answers "if this frame is sent, does it arrive, and how well?"
for one transmitter and one receiver, as though nobody else existed. That is
the right model for a link with capacity to spare and the wrong one for a
crowded LoRa channel, where the binding constraints are all *between*
transmissions: a frame occupies the air for a measurable time, two frames
overlapping at a receiver destroy each other, a radio cannot hear while it
transmits, and a regulator caps how much of each hour it may transmit at all.

A `Medium`, attached to a `Link`, adds exactly those:

- **Airtime.** Every frame takes `phy.airtime_s(len)` to send — LoRa's
  time-on-air formula (`LoRaPhy`) or a plain bit rate (`FixedRate`) — and
  arrives when it has finished, not instantly.
- **One frame at a time.** Each node's radio on the link sends its queue
  back to back; frames wait their turn, and a queue past `queue_limit` drops
  rather than grows.
- **Collisions, with capture.** A reception survives only if its signal
  beats the summed power of everything else overlapping it at that receiver
  by `capture_db`. Two equal frames kill each other; a much stronger one
  survives a weak one, as real FSK and LoRa receivers do. This is pure ALOHA:
  nobody listens before talking, which is what LoRa mesh radios typically do.
  On a `LoRaPhy` link a jammer is judged finer, symbol by symbol
  (`LoRaPhy.survives`), since a LoRa receiver integrates and error-corrects
  per symbol; overlapping frames are still judged over the whole frame.
- **Half-duplex.** A radio transmitting during any part of a reception
  misses it.
- **Duty cycle.** After a transmission of `T`, the radio stays silent for
  `T * (1/duty_cycle - 1)` — the per-transmission off-time form of the ETSI
  EN 300 220 limit (1% in most of the EU 868 MHz band).

None of it changes the channel model: the channel still decides how likely a
lone frame is to survive the noise, and the medium decides whether it was
alone. A channel that reports no RSSI (`PerfectWire`) is treated as every
frame arriving at equal strength, so any overlap is fatal.

`RadioStats` counts what each radio did, and `EnergyModel` turns its
transmit, receive and idle time into energy — the input to a battery-life
estimate.
"""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Callable
from typing import Protocol, runtime_checkable

__all__ = [
    "EnergyModel",
    "FixedRate",
    "LoRaPhy",
    "Medium",
    "Phy",
    "RadioStats",
    "SymbolBlock",
    "off_time_s",
]


@runtime_checkable
class Phy(Protocol):
    """How long a frame of a given size occupies the air."""

    def airtime_s(self, frame_len: int) -> float:
        """Seconds on the air for `frame_len` bytes of link frame."""
        ...


@dataclasses.dataclass(frozen=True)
class LoRaPhy:
    """LoRa time-on-air (Semtech AN1200.13).

    `sf` 6..12 (SF6 needs an implicit header on real radios), `bw_hz`
    (125/250/500 kHz), `cr` 1..4 meaning 4/5..4/8,
    `preamble` symbols. Low-data-rate optimisation switches on automatically
    when a symbol exceeds 16 ms (SF11/12 at 125 kHz), as the radios require.

    `max_payload` is the most one LoRa packet carries; a longer link frame is
    split into that many packets and pays each one's preamble and header —
    what `libs/lora-link`'s fragmentation does on the real radio.

    A jammer is judged against it symbol by symbol (`survives`, `blocks`),
    with the coding rate's error correction.
    """

    sf: int = 7
    bw_hz: float = 125e3
    cr: int = 1
    preamble: int = 8
    explicit_header: bool = True
    crc: bool = True
    max_payload: int = 255

    def __post_init__(self) -> None:
        if not 6 <= self.sf <= 12:
            raise ValueError(f"spreading factor {self.sf} outside 6..12")
        if not 1 <= self.cr <= 4:
            raise ValueError(f"coding rate {self.cr} outside 1..4 (4/5..4/8)")
        if self.max_payload <= 0:
            raise ValueError("max_payload must be positive")
        if self.bw_hz <= 0:
            raise ValueError("bw_hz must be positive")
        if self.preamble < 0:
            raise ValueError("preamble must not be negative")

    @property
    def symbol_s(self) -> float:
        """One symbol's duration."""
        return (2**self.sf) / self.bw_hz

    def _payload_blocks(self, payload: int) -> int:
        """Interleaver blocks of `4 + cr` symbols after the header block, for
        one packet of `payload` bytes (Semtech AN1200.13's time-on-air
        formula, read block by block)."""
        de = 1 if self.symbol_s > 0.016 else 0
        ih = 0 if self.explicit_header else 1
        numerator = 8 * payload - 4 * self.sf + 28 + 16 * int(self.crc) - 20 * ih
        return max(math.ceil(numerator / (4 * (self.sf - 2 * de))), 0)

    def _packet_s(self, payload: int) -> float:
        symbols = 8 + self._payload_blocks(payload) * (self.cr + 4)
        return (self.preamble + 4.25 + symbols) * self.symbol_s

    def _payloads(self, frame_len: int) -> list[int]:
        """The packets a link frame is sent as, by payload size."""
        full, rest = divmod(frame_len, self.max_payload)
        return [self.max_payload] * full + ([rest] if rest or not full else [])

    def airtime_s(self, frame_len: int) -> float:
        return sum(self._packet_s(p) for p in self._payloads(frame_len))

    def blocks(self, frame_len: int) -> list[SymbolBlock]:
        """`frame_len`'s airtime as the blocks a LoRa receiver decodes, back
        to back from offset 0, one packet after another. Each packet is:

        - the preamble, sync word and start-of-frame delimiter
          (`preamble + 4.25` symbols), with nothing to correct an error;
        - the header block, 8 symbols always sent at CR 4/8 (present with an
          implicit header too: it then carries payload);
        - the payload's interleaver blocks, `4 + cr` symbols each.

        The diagonal interleaver puts one bit of every Hamming codeword of a
        block in each of its symbols, so a symbol demodulated to the wrong
        bin costs each codeword at most one bit, and a code that corrects
        one error per codeword corrects one lost symbol per block: CR 4/7
        and 4/8 (Hamming 7,4 and 8,4) do; 4/5 (parity) and 4/6 (shortened
        Hamming, used for detection) do not. This is the receiver structure
        of the reverse-engineered LoRa PHY (Robyns et al. 2018; Tapparel et
        al. 2020, gr-lora_sdr), not a Semtech figure.
        """
        payload_correct = 1 if self.cr >= 3 else 0
        ts = self.symbol_s
        out: list[SymbolBlock] = []
        t_s = 0.0

        def add(symbols: float, correctable: int) -> None:
            nonlocal t_s
            end_s = t_s + symbols * ts
            out.append(SymbolBlock(t_s, end_s, symbols, correctable))
            t_s = end_s

        for payload in self._payloads(frame_len):
            add(self.preamble + 4.25, 0)
            add(8, 1)
            for _ in range(self._payload_blocks(payload)):
                add(self.cr + 4, payload_correct)
        return out

    def survives(
        self, frame_len: int, symbol_lost: Callable[[float, float], bool]
    ) -> bool:
        """Whether a `frame_len` frame decodes, given which of its symbols
        were lost. `symbol_lost(start_s, end_s)` is asked about every symbol
        window (`SymbolBlock.windows`), offsets from the frame's start; the
        frame survives if no block loses more symbols than it corrects."""
        ts = self.symbol_s
        for block in self.blocks(frame_len):
            lost = 0
            for start_s, end_s in block.windows(ts):
                if symbol_lost(start_s, end_s):
                    lost += 1
                    if lost > block.correctable:
                        return False
        return True


@dataclasses.dataclass(frozen=True)
class SymbolBlock:
    """One stretch of a LoRa packet decoded as a unit (`LoRaPhy.blocks`):
    `[start_s, end_s)` from the frame's start, `symbols` long (the sync block
    ends on a quarter symbol), and how many lost symbols its coding corrects.
    """

    start_s: float
    end_s: float
    symbols: float
    correctable: int

    def windows(self, symbol_s: float) -> list[tuple[float, float]]:
        """Its symbols' `[start_s, end_s)` windows. A fractional tail (the sync
        block's quarter downchirp) is folded into the last window rather than
        judged alone: it is the end of the start-of-frame delimiter, not a
        symbol of its own, and averaging a burst over a quarter symbol would
        count it four times over."""
        count = max(1, math.floor(self.symbols + 1e-9))
        return [
            (
                self.start_s + i * symbol_s,
                self.end_s if i == count - 1 else self.start_s + (i + 1) * symbol_s,
            )
            for i in range(count)
        ]


@dataclasses.dataclass(frozen=True)
class FixedRate:
    """A plain bit-rate PHY: `(frame_len + overhead_bytes) * 8 / bitrate_bps`.
    `overhead_bytes` is the preamble, sync word and PHY header — 6 for an
    802.15.4 frame, for instance."""

    bitrate_bps: float
    overhead_bytes: int = 0

    def __post_init__(self) -> None:
        if self.bitrate_bps <= 0:
            raise ValueError("bitrate_bps must be positive")
        if self.overhead_bytes < 0:
            raise ValueError("overhead_bytes must not be negative")

    def airtime_s(self, frame_len: int) -> float:
        return (frame_len + self.overhead_bytes) * 8 / self.bitrate_bps


# Ported to the browser sandbox's engine (`libs/wayfinder-sandbox/src/radio.rs`'s `Medium`,
# design 42 §5): a change to this model is a change to the pair, and the
# sandbox's scenario files are read here by `wayfinder_sim.sandbox`.
@dataclasses.dataclass(frozen=True)
class Medium:
    """The contention rules of one shared segment (see the module docs)."""

    phy: Phy
    capture_db: float = 6.0
    """How far a frame must out-power the sum of its overlapping interferers
    to survive. ~6 dB is the usual figure for LoRa at the same spreading
    factor and for narrowband FSK."""
    duty_cycle: float = 1.0
    """Share of time a radio may transmit, enforced as per-transmission
    off-time. `1.0` means unregulated."""
    queue_limit: int = 32
    """Frames a radio holds waiting for the air before it starts dropping."""

    def __post_init__(self) -> None:
        if not 0.0 < self.duty_cycle <= 1.0:
            raise ValueError(f"duty_cycle {self.duty_cycle} outside (0, 1]")
        if self.queue_limit < 1:
            raise ValueError("queue_limit must be at least 1")

    def off_time_s(self, airtime_s: float) -> float:
        """Silence owed after a transmission of `airtime_s`."""
        return off_time_s(self.duty_cycle, airtime_s)


def off_time_s(duty_cycle: float, airtime_s: float) -> float:
    """Silence a radio keeping to `duty_cycle` owes after `airtime_s` on air."""
    return airtime_s * (1.0 / duty_cycle - 1.0)


@dataclasses.dataclass
class RadioStats:
    """What one node's radios did on media-carrying links, summed over them
    (`jammed` alone also counts on links with no medium).

    `Simulation.radio_stats` hands out a snapshot; subtract two of them for
    what happened in between.

    `rx_airtime_s` is time spent receiving anything — frames for others and
    frames that collided included, since the radio burns receive power on all
    of them — counted once where receptions overlap.
    """

    tx_frames: int = 0
    tx_airtime_s: float = 0.0
    rx_frames: int = 0
    """Frames received intact and handed to the router."""
    rx_airtime_s: float = 0.0
    collisions: int = 0
    """Receptions lost to overlap with other transmissions or interference."""
    jammed: int = 0
    """Receptions lost to a `Jammer`'s interference (counted here on any
    link, contended or not)."""
    half_duplex_losses: int = 0
    """Receptions lost because this radio was transmitting at the time."""
    outage_losses: int = 0
    """Frames lost to a node powering off: queued on, or on the air from, a
    transmitter that died, or landing on a receiver that had."""
    noise_losses: int = 0
    """Receptions that were alone on the air and lost to the channel anyway."""
    retune_losses: int = 0
    """Receptions lost because this radio changed channel during them, or was
    still settling on one (`Simulation.tune`)."""
    queue_drops: int = 0
    """Frames discarded because the transmit queue was full."""
    duty_wait_s: float = 0.0
    """Total time frames spent waiting out duty-cycle off-time."""
    budget_drops: int = 0
    """Frames an adversary could not afford to send (`energy_budget_mj`).
    Always zero for a member."""
    jam_s: float = 0.0
    """Time an adversary spent jamming (`Simulation.jam`), on any link.
    Always zero for a member."""

    def __add__(self, other: RadioStats) -> RadioStats:
        """Both sets of counters together, e.g. one node's radios on two
        links."""
        return RadioStats(
            **{
                f.name: getattr(self, f.name) + getattr(other, f.name)
                for f in dataclasses.fields(RadioStats)
            }
        )

    def __sub__(self, earlier: RadioStats) -> RadioStats:
        """What happened between `earlier` and this snapshot."""
        return RadioStats(
            **{
                f.name: getattr(self, f.name) - getattr(earlier, f.name)
                for f in dataclasses.fields(RadioStats)
            }
        )


@dataclasses.dataclass(frozen=True)
class EnergyModel:
    """Radio power draw by state, in milliwatts.

    Defaults are an SX1262-class LoRa radio at 3.3 V: ~14 dBm transmit
    (~45 mA), receive (~5 mA), and a duty-cycled listen (~0.6 mA) standing in
    for idle — the radio alone, not the MCU or sensors.
    """

    tx_mw: float = 150.0
    rx_mw: float = 17.0
    idle_mw: float = 2.0

    def energy_mj(self, elapsed_s: float, stats: RadioStats) -> float:
        """Energy over `elapsed_s` given what the radio did, in millijoules."""
        idle_s = max(0.0, elapsed_s - stats.tx_airtime_s - stats.rx_airtime_s)
        return (
            stats.tx_airtime_s * self.tx_mw
            + stats.rx_airtime_s * self.rx_mw
            + idle_s * self.idle_mw
        )

    @staticmethod
    def battery_life_h(capacity_mwh: float, average_power_mw: float) -> float:
        """Hours a battery of `capacity_mwh` lasts at `average_power_mw`."""
        if average_power_mw <= 0:
            return math.inf
        return capacity_mwh / average_power_mw
