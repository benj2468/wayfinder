"""Pins what `sim/scenarios/pulse_jam_sweep.py` claims: a jammer that keeps to
a duty-cycle limit, as a regulation-compliant radio must, still denies a LoRa
link everything if its pulses come at least once per frame airtime, for its
duty cycle's share of a continuous jammer's energy.

The full grid is the script's job. These tests pin what its numbers rest on:
how a run's window and energy are counted, that every pulse in the grid keeps
to its duty cycle, and, on a few cells, the shape the summary reports.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

import pulse_jam_sweep
from pulse_jam_sweep import (
    COUNTED_WINDOW,
    CRS,
    DUTIES,
    JAM_WINDOW,
    ON_S,
    POWER_DBM,
    RATE_HZ,
    SFS,
    TICK_MS,
    TOTAL,
    airtime_s,
    cells,
    run_case,
    run_sweep,
    showcase,
    summarise,
    symbol_s,
    worst_delivered,
)
from wayfinder_sim.scenario import FIXED_MACS
from wayfinder_sim.showcase import showcase_dict


def test_the_jam_window_is_whole_pulse_periods_for_every_cell():
    # Any window a whole number of periods long holds exactly `duty` of it
    # on, wherever the pulses fall: that is what makes every cell at one duty
    # pay the same energy.
    lo, hi = JAM_WINDOW
    assert lo < hi
    for duty in DUTIES:
        for on_s in ON_S:
            periods = (hi - lo) / (on_s / duty)
            assert periods >= 2
            assert math.isclose(periods, round(periods), rel_tol=1e-9)


def test_energy_is_the_adversarys_own_time_on_and_its_duty_share():
    continuous = run_case(7, 1.0, None, seed=0)
    pulsed = run_case(7, 0.01, 0.1, seed=0)
    width = JAM_WINDOW[1] - JAM_WINDOW[0]
    assert continuous.jam_s == pytest.approx(width)
    assert pulsed.jam_s == pytest.approx(0.01 * width)
    assert continuous.energy_mj == pytest.approx(10 ** (POWER_DBM / 10) * width)
    assert pulsed.energy_mj == pytest.approx(0.01 * continuous.energy_mj)


def test_only_packets_sent_inside_the_jam_window_are_counted():
    run = run_case(7, 1.0, None, seed=0)
    lo, hi = COUNTED_WINDOW
    assert JAM_WINDOW[0] <= lo < hi < JAM_WINDOW[1]
    assert run.sent == pytest.approx((hi - lo) * RATE_HZ, abs=1)


def test_without_a_jammer_the_link_loses_only_to_its_own_adverts():
    # The jammer-free twin loses the stream frames that land on `b`'s own
    # OGMs (no carrier sense): about a fifth at SF7, about half at SF9, whose
    # adverts are four times longer. Those are not counted as denials, and a
    # denial share is over what the twin delivered.
    bound = {7: 0.25, 9: 0.6}
    for sf in SFS:
        run = run_case(sf, 1.0, None, seed=0)
        assert run.sent >= 150
        assert run.baseline_lost / run.sent < bound[sf]


def test_a_continuous_jammer_denies_everything_mostly_by_killing_the_route():
    run = run_case(7, 1.0, None, seed=0)
    assert run.denied_share == 1.0
    # `b` hears nothing, so it never re-floods `a`'s OGMs, `a` never sees its
    # link to `b` as bidirectional, and the source drops the stream for want
    # of a route rather than sending it into the noise.
    assert run.route_lost > 0.8 * run.denied


def test_a_ten_percent_jammer_pulsing_faster_than_a_frame_denies_everything():
    # SF7 frames take ~78 ms; 5 ms on every 50 ms leaves no gap one fits in.
    assert airtime_s(7) > 0.05
    run = run_case(7, 0.1, 0.005, seed=0)
    assert run.denied_share == 1.0
    assert run.mj_per_denial == pytest.approx(
        0.1 * run_case(7, 1.0, None, seed=0).mj_per_denial
    )


def test_pulses_spaced_wider_than_a_frame_deny_little_more_than_their_share():
    # 100 ms on every 10 s at 1%: frames slip between pulses.
    run = run_case(7, 0.01, 0.1, seed=0)
    assert run.denied_share < 0.05
    assert run.route_lost == 0


def test_the_threshold_tracks_the_frame_airtime():
    # 20 ms on every 200 ms at 10%: wider than an SF7 frame, narrower than an
    # SF9 one (~260 ms), which is four times longer.
    assert airtime_s(9) > 0.2 > airtime_s(7)
    assert run_case(9, 0.1, 0.02, seed=0).denied_share == 1.0
    assert run_case(7, 0.1, 0.02, seed=0).denied_share < 0.7


def test_symbols_are_the_lora_symbol_time():
    assert symbol_s(7) == pytest.approx(1.024e-3)
    assert symbol_s(9) == pytest.approx(4.096e-3)


def test_the_summary_and_export_hold_on_a_cut_down_grid():
    runs = [
        run_case(sf, duty, on_s, seed=seed)
        for seed in (0, 1)
        for sf in (7,)
        for duty, on_s in ((1.0, None), (0.1, 0.005), (0.1, 0.1))
    ]
    table = summarise(runs)
    assert table[(7, 1, 0.1, 0.005)].denied_share == 1.0
    assert table[(7, 1, 0.1, 0.1)].denied_share < 0.5
    data = showcase_dict(showcase(runs, seeds=2))
    assert data["slug"] == "pulse-jam-sweep"
    assert data["table"][0][0] == "SF"


def test_a_pulse_under_a_quarter_symbol_costs_no_symbol_enough_to_lose_it():
    # 1 ms every 100 ms at SF9 is 0.24 of a 4.1 ms symbol: as strong as the
    # signal while on, about 6.2 dB under it averaged over the symbol, which
    # clears the 6 dB capture margin. The demodulator integrates it away.
    assert run_case(9, 0.01, 0.001, seed=0).denied_share == 0.0


def test_half_symbol_pulses_still_deny_all_of_sf7_at_one_percent():
    # 0.5 ms every 50 ms: half an SF7 symbol, 3 dB short of capture, and
    # spaced closer than a frame, so nearly every frame loses a symbol CR 4/5
    # cannot correct (a few escape, the pulse straddling two symbols or
    # landing in the header block), and the route mostly dies with them.
    assert run_case(7, 0.01, 0.0005, seed=0).denied_share >= TOTAL


def test_the_headline_says_so_when_no_pulse_denies_the_whole_link():
    runs = [
        run_case(9, duty, on_s, seed=0)
        for duty, on_s in ((1.0, None), (0.01, 0.001), (0.01, 0.005))
    ]
    data = showcase_dict(showcase(runs, seeds=1))
    one_percent = next(h for h in data["headlines"] if h["value"] == "1%")
    assert "never" in one_percent["label"]


def test_the_tick_grid_never_divides_a_pulse_period():
    # The sim sends a frame only when its node ticks, so frames leave on a
    # grid of `TICK_MS`. A grid that shares a factor with a pulse period
    # keeps each seed's frames at a few fixed phases against the pulses, and
    # the seed then measures that phase, not the pulse shape: with the
    # derived 50 ms tick every period in `ON_S` (all 2^a 5^b ms) locks on.
    for duty in DUTIES:
        for on_s in ON_S:
            period_ms = round(on_s / duty * 1000)
            assert math.isclose(period_ms, on_s / duty * 1000)
            assert math.gcd(TICK_MS, period_ms) == 1


def test_seeds_differ_by_draw_not_by_a_phase_lock():
    # 1 ms every 100 ms at SF7 and 1%: with frames locked to a 50 ms tick,
    # seeds 0-3 split into ~55% and ~99%, two phases rather than one pulse
    # shape. Off the lock, every seed sees every phase and they agree.
    shares = [run_case(7, 0.01, 0.001, seed=seed).denied_share for seed in range(4)]
    assert max(shares) - min(shares) < 0.2


def test_the_grid_runs_every_coding_rate():
    # 4/5 to 4/8, each against every pulse and a continuous jammer.
    assert CRS == (1, 2, 3, 4)
    grid = cells()
    for cr in CRS:
        assert (7, cr, 1.0, None) in grid
        assert (9, cr, 0.01, 0.002) in grid


def test_a_run_records_its_coding_rate_and_what_it_delivered():
    run = run_case(7, 0.01, 0.0005, seed=0, cr=3)
    assert run.cr == 3
    # Delivered counts every packet in the window that arrived. That is at
    # least what the twin delivered less the denials, and can be more: a
    # jammed run's frames move, so a few the twin lost to its own adverts
    # get through here.
    assert run.delivered >= run.sent - run.baseline_lost - run.denied
    assert run.delivered <= run.sent - run.denied
    assert run.delivered_share == pytest.approx(run.delivered / run.sent)


def test_cr_4_7_saves_most_of_sf7_from_a_half_symbol_one_percent_jammer():
    # 0.5 ms every 50 ms costs nearly every SF7 frame one symbol: fatal in a
    # CR 4/5 payload block, corrected in a CR 4/7 one. What it still denies
    # is the frames that meet two pulses in one block, or lose the preamble.
    assert run_case(7, 0.01, 0.0005, seed=0, cr=1).denied_share >= TOTAL
    assert run_case(7, 0.01, 0.0005, seed=0, cr=3).denied_share < 0.4


def test_no_coding_rate_saves_the_link_from_a_ten_percent_jammer():
    # 0.5 ms every 5 ms puts several pulses in every block: one corrected
    # symbol per block is not enough.
    for cr in CRS:
        assert run_case(7, 0.1, 0.0005, seed=0, cr=cr).denied_share == 1.0


def test_a_longer_coding_rate_costs_the_jammer_free_link_delivery():
    # With no carrier sense, a longer frame collides with more of the
    # link's own adverts: CR 4/8 frames are ~45% longer than CR 4/5 ones.
    def free(sf: int, cr: int) -> float:
        run = run_case(sf, 1.0, None, seed=0, cr=cr)
        return 1.0 - run.baseline_lost / run.sent

    assert airtime_s(9, 4) > 1.3 * airtime_s(9, 1)
    assert free(9, 4) < free(9, 1) - 0.05


def test_cr_4_6_corrects_nothing_and_only_lengthens_sf9_frames():
    # CR 4/6 detects a lost symbol but corrects none, so against the best
    # 1% SF9 pulse (2 ms every 200 ms) it only stretches frames over more
    # pulses: the jammer denies more of it than of CR 4/5.
    def mean(cr: int) -> float:
        runs = [run_case(9, 0.01, 0.002, seed=s, cr=cr) for s in range(3)]
        return sum(r.denied_share for r in runs) / len(runs)

    assert mean(2) > mean(1)


def test_worst_delivered_is_the_least_any_pulse_shape_leaves():
    runs = [
        run_case(7, duty, on_s, seed=0, cr=cr)
        for cr in (1, 3)
        for duty, on_s in ((0.01, 0.0005), (0.01, 0.005))
    ]
    table = summarise(runs)
    for cr in (1, 3):
        shape, left = worst_delivered(table, 7, cr, 0.01)
        assert shape in (0.0005, 0.005)
        assert left == min(
            table[(7, cr, 0.01, on)].delivered_share for on in (0.0005, 0.005)
        )
    assert worst_delivered(table, 7, 3, 0.01)[1] > worst_delivered(table, 7, 1, 0.01)[1]


def test_the_showcase_reports_the_coding_rate_defence():
    runs = [
        run_case(7, duty, on_s, seed=0, cr=cr)
        for cr in (1, 3)
        for duty, on_s in ((1.0, None), (0.01, 0.0005), (0.01, 0.005))
    ]
    data = showcase_dict(showcase(runs, seeds=1))
    assert any(h["value"] == "CR 4/7" for h in data["headlines"])
    assert data["table"][0][:2] == ["SF", "CR"]
    assert any("coding rate" in c["title"] for c in data["charts"])


@pytest.mark.parametrize("mac_offset", [0, 1000])
def test_the_sweep_draws_each_seeds_ogm_schedule_from_that_seed(
    monkeypatch, mac_offset
):
    # wf-zywu: with the fixed MACs every seed ran both radios on one schedule,
    # and what this link loses with no jammer is its own adverts.
    grid = [(7, 1, 1.0, None), (7, 3, 0.01, 0.001)]
    monkeypatch.setattr(pulse_jam_sweep, "cells", lambda: grid)
    assert run_sweep((0, 1), mac_offset=mac_offset) == [
        run_case(sf, duty, on, seed=seed, cr=cr, mac_seed=seed + mac_offset)
        for seed in (0, 1)
        for sf, cr, duty, on in grid
    ]


def test_a_mac_seed_reaches_the_jammed_run_and_its_twin():
    def run(**kw):
        return run_case(9, 0.01, 0.05, seed=0, **kw)

    drawn = run(mac_seed=0)
    assert drawn == run(mac_seed=0)
    # The twin's losses are the link's own adverts, so another schedule moves
    # them: a twin left on the fixed MACs would count them as the jammer's.
    assert drawn.baseline_lost != run(mac_seed=FIXED_MACS).baseline_lost
    assert drawn != run(mac_seed=1000)
