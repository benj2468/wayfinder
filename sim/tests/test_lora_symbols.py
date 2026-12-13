"""LoRa reception judged symbol by symbol, not by any overlap.

A LoRa demodulator dechirps each symbol and integrates it over the symbol's
whole duration, so a noise burst covering a fraction `f` of a symbol costs
that symbol `f` of the burst's energy. The payload is Hamming-coded and
diagonally interleaved over blocks of `4 + cr` symbols, which spreads each
symbol's bits over every codeword in the block: at CR 4/7 and 4/8 one lost
symbol per block is corrected, at 4/5 and 4/6 none is. The first block
after the sync word (the header block) is always sent at CR 4/8. A lost
preamble or sync symbol is fatal, the conservative choice. These tests pin
that model (`LoRaPhy.blocks`, `LoRaPhy.survives`) and the `Simulation`'s use
of it against a jammer.
"""

from __future__ import annotations

import itertools

import pytest

pytest.importorskip("simpy")

import wayfinder_py as wf
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Jammer
from wayfinder_sim.link import Link
from wayfinder_sim.medium import LoRaPhy, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

# SF7, 125 kHz, explicit header, CRC on, 8-symbol preamble.
SF7 = LoRaPhy(sf=7, bw_hz=125e3)
TS = SF7.symbol_s
SYNC = SF7.preamble + 4.25
"""Preamble plus sync word and start-of-frame delimiter, in symbols."""


def _lost_at(*symbols: float):
    """A `symbol_lost` predicate losing exactly the symbol windows starting
    at the given symbol offsets from the frame's start."""
    starts = [s * TS for s in symbols]

    def lost(start_s: float, end_s: float) -> bool:
        return any(abs(start_s - s) < TS * 1e-6 for s in starts)

    return lost


# --- the frame's layout -----------------------------------------------------


@pytest.mark.parametrize("cr", [1, 2, 3, 4])
@pytest.mark.parametrize("frame_len", [1, 20, 34, 255, 300, 600])
def test_blocks_tile_the_frame_back_to_back_over_its_whole_airtime(cr, frame_len):
    phy = LoRaPhy(sf=7, bw_hz=125e3, cr=cr)
    blocks = phy.blocks(frame_len)
    assert blocks[0].start_s == 0.0
    for prev, nxt in itertools.pairwise(blocks):
        assert nxt.start_s == pytest.approx(prev.end_s, abs=1e-12)
    assert blocks[-1].end_s == pytest.approx(phy.airtime_s(frame_len), rel=1e-9)


def test_a_packet_is_a_sync_block_a_header_block_then_payload_blocks():
    # 20 bytes at SF7 CR 4/5: 7 payload blocks of 5 symbols.
    blocks = SF7.blocks(20)
    assert [b.symbols for b in blocks] == [SYNC, 8] + [5] * 7
    assert [b.correctable for b in blocks] == [0, 1] + [0] * 7
    blocks = LoRaPhy(sf=7, bw_hz=125e3, cr=4).blocks(20)
    assert [b.symbols for b in blocks][2:] == [8] * 7
    assert all(b.correctable == 1 for b in blocks[1:])


def test_a_fragmented_frame_repeats_the_layout_for_each_packet():
    phy = LoRaPhy(sf=7, bw_hz=125e3, max_payload=100)
    one = phy.blocks(100)
    blocks = phy.blocks(250)
    syncs = [b for b in blocks if b.symbols == SYNC]
    assert len(syncs) == 3
    assert syncs[1].start_s == pytest.approx(one[-1].end_s)


def test_the_sync_blocks_quarter_symbol_is_folded_into_its_last_window():
    sync = SF7.blocks(20)[0]
    windows = sync.windows(TS)
    assert len(windows) == 12
    assert all(e - s == pytest.approx(TS) for s, e in windows[:-1])
    assert windows[-1][1] - windows[-1][0] == pytest.approx(1.25 * TS)
    assert windows[-1][1] == pytest.approx(sync.end_s)


# --- what survives ----------------------------------------------------------


def test_a_clean_frame_survives():
    assert SF7.survives(20, lambda s, e: False)


def test_one_lost_payload_symbol_is_fatal_at_cr_4_5():
    assert not SF7.survives(20, _lost_at(SYNC + 8 + 2))


@pytest.mark.parametrize("cr", [3, 4])
def test_cr_4_7_and_4_8_correct_one_lost_symbol_per_block(cr):
    phy = LoRaPhy(sf=7, bw_hz=125e3, cr=cr)
    first = SYNC + 8
    assert phy.survives(20, _lost_at(first + 1))
    # One in each of two blocks: each block corrects its own.
    assert phy.survives(20, _lost_at(first + 1, first + 4 + cr + 1))
    # Two in one block: past what Hamming corrects.
    assert not phy.survives(20, _lost_at(first + 1, first + 2))


def test_cr_4_6_detects_but_does_not_correct():
    assert not LoRaPhy(sf=7, bw_hz=125e3, cr=2).survives(20, _lost_at(SYNC + 8 + 1))


def test_the_header_block_is_sent_at_cr_4_8_whatever_the_payload_rate():
    assert SF7.survives(20, _lost_at(SYNC + 3))
    assert not SF7.survives(20, _lost_at(SYNC + 3, SYNC + 5))


def test_a_lost_preamble_or_sync_symbol_is_fatal():
    assert not SF7.survives(20, _lost_at(0))
    assert not SF7.survives(20, _lost_at(SYNC - 1.25))  # the last downchirp


def test_symbol_reception_off_restores_any_lost_window_is_fatal():
    phy = LoRaPhy(sf=7, bw_hz=125e3, cr=4, symbol_reception=False)
    assert not phy.survives(20, _lost_at(SYNC + 3))
    assert phy.survives(20, lambda s, e: False)


# --- against a jammer -------------------------------------------------------

GARBAGE = bytes(wf.PyMac.BROADCAST.bytes) + bytes(6) + b"\xff\xff" + bytes(20)
"""A broadcast frame the routers drop as malformed: it only occupies the air."""
SENT_S = 5.0
RADIO = FreeSpacePathLoss(
    freq_hz=868e6, tx_power_dbm=14.0, noise_sigma_db=0.0, delivery_steepness=5.0
)


def _hit(phy: LoRaPhy, burst: tuple[float, float]):
    """`a` sends one frame to `b` at `SENT_S`; a jammer as strong at `b` as
    `a` is (equal distance, equal power: 0 dB SIR while it is on) is on over
    `burst`, given in symbols from the frame's start. Returns `b`'s stats."""
    nodes = [
        Node("a", mobility=Static(Vec3(-100.0, 0.0, 0.0)), trickle=(60_000, 60_000)),
        Node("b", mobility=Static(Vec3(0.0, 0.0, 0.0)), trickle=(60_000, 60_000)),
    ]
    medium = Medium(phy=phy, capture_db=6.0)
    sim = Simulation(nodes, [Link(("a", "b"), RADIO, medium=medium)], seed=0)
    sim.add_jammer(
        Jammer(
            "j",
            mobility=Static(Vec3(100.0, 0.0, 0.0)),
            power_dbm=14.0,
            freq_hz=868e6,
            active=(SENT_S + burst[0] * TS, SENT_S + burst[1] * TS),
        )
    )
    sim.inject("a", GARBAGE, at_s=SENT_S)
    sim.run(until_s=SENT_S + 1.0)
    return sim.radio_stats("b")


def _payload(k: float) -> float:
    """Symbol offset of the frame's `k`th payload symbol."""
    return SYNC + 8 + k


def test_a_burst_over_a_fifth_of_a_symbol_costs_it_too_little_energy_to_lose_it():
    # 0 dB while on, averaged over the symbol: +7 dB, past the 6 dB capture.
    b = _hit(SF7, (_payload(2.4), _payload(2.6)))
    assert (b.rx_frames, b.jammed) == (1, 0)


def test_a_burst_over_a_whole_symbol_loses_the_frame_at_cr_4_5():
    b = _hit(SF7, (_payload(2.0), _payload(3.0)))
    assert (b.rx_frames, b.jammed) == (0, 1)


def test_a_burst_over_a_whole_symbol_is_corrected_at_cr_4_8():
    b = _hit(LoRaPhy(sf=7, bw_hz=125e3, cr=4), (_payload(2.0), _payload(3.0)))
    assert (b.rx_frames, b.jammed) == (1, 0)


def test_a_burst_over_two_symbols_of_one_block_is_not_corrected():
    b = _hit(LoRaPhy(sf=7, bw_hz=125e3, cr=4), (_payload(2.0), _payload(4.0)))
    assert (b.rx_frames, b.jammed) == (0, 1)


def test_with_symbol_reception_off_any_overlap_is_still_fatal():
    phy = LoRaPhy(sf=7, bw_hz=125e3, symbol_reception=False)
    b = _hit(phy, (_payload(2.4), _payload(2.6)))
    assert (b.rx_frames, b.jammed) == (0, 1)


def test_a_short_burst_on_the_sync_words_last_quarter_is_averaged_over_more():
    # A fifth of a symbol at the very end of the delimiter: averaged over the
    # last 1.25-symbol window it is +8 dB, short of nothing.
    b = _hit(SF7, (SYNC - 0.2, SYNC))
    assert (b.rx_frames, b.jammed) == (1, 0)
