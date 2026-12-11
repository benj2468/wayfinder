"""Pins what `sim/scenarios/hopping_sweep.py` claims: roadmap 1.3's metric,
the energy a jammer pays per denied packet, against the number of channels a
link hops over, for a continuous and a reactive jammer, parked on one channel
or spread over the whole hop span.

The sweep's full grid is the script's job. These tests pin what its published
numbers rest on: that one channel means a fixed link, that the link is clean
before the jammer switches on, how a run's denials and energy are counted,
and, on a few hop counts, the shape the summary reports.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from hopping_sweep import (
    COUNTED_WINDOW,
    DWELL_S,
    HOP_COUNTS,
    JAM_WINDOW,
    MAX_CHANNELS,
    SPAN,
    STRATEGIES,
    WIDTH_HZ,
    hop_set,
    run_case,
    run_sweep,
    showcase,
    summarise,
)
from wayfinder_sim.showcase import showcase_dict


def test_one_channel_is_a_fixed_link_and_more_hop_inside_the_span():
    assert hop_set(1, seed=0) is None
    hops = hop_set(8, seed=0)
    assert hops is not None and len(hops.channels) == 8
    assert all(SPAN[0] <= lo < hi <= SPAN[1] for lo, hi in hops.channels)
    # The most channels of WIDTH_HZ the span holds without overlap.
    assert MAX_CHANNELS == math.floor((SPAN[1] - SPAN[0]) / WIDTH_HZ)
    assert max(HOP_COUNTS) <= MAX_CHANNELS
    assert HOP_COUNTS[0] == 1


def test_the_counted_window_is_whole_hop_cycles_at_every_hop_count():
    # The hop order is a repeated permutation, so a window that is not a whole
    # number of cycles sees the jammer's channel once or twice depending on
    # where the seed put it, not the fraction the window's length implies.
    lo, hi = COUNTED_WINDOW
    assert JAM_WINDOW[0] < lo < hi < JAM_WINDOW[1]
    for n in HOP_COUNTS:
        cycles = (hi - lo) / (n * DWELL_S)
        assert cycles >= 1.0
        assert cycles == pytest.approx(round(cycles), abs=1e-9), n


def test_the_strategies_are_parked_and_spread_continuous_and_reactive():
    assert set(STRATEGIES) == {
        "parked",
        "parked_reactive",
        "spread",
        "spread_reactive",
    }


def test_a_run_is_clean_before_the_jammer_and_counts_its_window():
    run = run_case(8, "parked", seed=0)
    assert run.clean_before == 1.0
    assert run.sent > 0
    assert 0 <= run.denied <= run.sent
    assert run.energy_j > 0.0
    assert run.mj_per_denial == pytest.approx(run.energy_j * 1000.0 / run.denied)


def test_a_run_is_deterministic_for_its_seed():
    assert run_case(8, "parked_reactive", seed=3) == run_case(
        8, "parked_reactive", seed=3
    )


def test_a_parked_jammer_denies_a_fixed_link_and_about_1_in_n_hops():
    assert run_case(1, "parked", seed=0).denied_share == 1.0
    for n in (8, 32):
        share = run_case(n, "parked", seed=0).denied_share
        assert share == pytest.approx(1.0 / n, abs=0.05)


def test_hopping_multiplies_a_continuous_parked_jammers_price_by_about_n():
    fixed = run_case(1, "parked", seed=0).mj_per_denial
    for n in (8, 32):
        ratio = run_case(n, "parked", seed=0).mj_per_denial / fixed
        assert ratio == pytest.approx(n, rel=0.4)


def test_a_reactive_parked_jammers_price_barely_moves_with_n():
    # It pays only for what it hears, and it hears only its own channel: the
    # hop count cuts how much it denies, not what each denial costs it.
    prices = [run_case(n, "parked_reactive", seed=0).mj_per_denial for n in (1, 8, 32)]
    assert max(prices) / min(prices) < 4.0
    assert run_case(32, "parked_reactive", seed=0).denied_share == pytest.approx(
        1.0 / 32, abs=0.05
    )


def test_a_spread_jammer_denies_every_hop_count_at_one_price():
    runs = [run_case(n, "spread", seed=0) for n in (1, 8, 32)]
    assert all(r.denied_share == 1.0 for r in runs)
    prices = {round(r.mj_per_denial, 6) for r in runs}
    assert len(prices) == 1


def test_a_run_that_denies_nothing_has_no_price():
    # A jammer that misses every frame has not bought a denial at any price.
    run = run_case(8, "parked", seed=0, power_dbm=-40.0)
    assert run.denied == 0
    assert run.mj_per_denial is None


def test_the_summary_and_export_report_every_strategy_and_hop_count():
    counts = (1, 8)
    runs = run_sweep(seeds=range(2), hop_counts=counts)
    assert len(runs) == len(STRATEGIES) * len(counts) * 2
    table = summarise(runs)
    assert set(table) == {(s, n) for s in STRATEGIES for n in counts}
    data = showcase_dict(showcase(runs, seeds=2))
    assert data["slug"] == "hopping-sweep"
    price = data["charts"][0]
    assert {s["name"] for s in price["series"]} == set(STRATEGIES.values())
    assert all(s["x"] == list(counts) for s in price["series"])
    assert JAM_WINDOW[0] < JAM_WINDOW[1]


def test_a_packet_lost_without_the_jammer_is_not_its_denial():
    # On some seeds the receiver's OGMs fall on the stream's frames and lose
    # about 6% of them to half-duplex, jammer or not. The jammer did not buy
    # those: a denial is a packet its jammer-free twin delivered.
    quiet = run_case(1, "parked", seed=3, power_dbm=-60.0)
    assert quiet.baseline_lost > 0
    assert quiet.denied == 0
    jammed = run_case(1, "parked", seed=3)
    assert jammed.denied == jammed.sent - jammed.baseline_lost
