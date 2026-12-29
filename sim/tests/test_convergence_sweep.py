"""Pins what `sim/scenarios/convergence_sweep.py` claims: how long a freshly
powered field takes until every radio holds a route to every other, against
its hop diameter and the Trickle schedule, on fields drawn from a seed.

The sweep over forty fields is the script's job. These tests pin what a
published number rests on: the hop diameter a field is binned by, how a
coverage series becomes "first full" and "settled", that a run that never
settles is counted rather than dropped, and that the schedule moves the time.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from convergence_sweep import (
    MIN_MEDIAN_FIELDS,
    RANGES,
    SCHEDULES_MS,
    Convergence,
    coverage_times,
    run_field,
    run_sweep,
    showcase,
    summarise,
)
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.randomise import FieldDraw, draw_field
from wayfinder_sim.scenario import FIXED_MACS
from wayfinder_sim.showcase import showcase_dict


def _half_delivery_range_m(radio: FreeSpacePathLoss) -> float:
    """The distance at which `radio`'s noiseless delivery is exactly 0.5:
    where the mean RSSI meets the waterfall's midpoint."""
    midpoint = (radio.rssi_floor_dbm + radio.rssi_ceiling_dbm) / 2
    budget_db = radio.tx_power_dbm + radio.rx_gain_dbi - midpoint
    return 10 ** ((budget_db - radio.path_loss_db(1.0)) / 20)


def _line(count: int, spacing_m: float, radio: FreeSpacePathLoss) -> FieldDraw:
    names = tuple(f"n{i}" for i in range(count))
    return FieldDraw(
        seed=0,
        side_m=spacing_m * count,
        names=names,
        mobilities=tuple(Static(Vec3(i * spacing_m, 0.0, 2.0)) for i in range(count)),
        radio=radio,
    )


def test_hop_diameter_is_the_longest_shortest_path_over_linked_pairs():
    radio = FreeSpacePathLoss(tx_power_dbm=14.0)
    reach = _half_delivery_range_m(radio)
    # Neighbours at 0.8 of the half-delivery range link; two apart do not.
    assert _line(4, 0.8 * reach, radio).hop_diameter() == 3
    # Everyone within range of everyone: one hop.
    assert _line(4, 0.2 * reach, radio).hop_diameter() == 1
    # A lone radio has nobody to reach.
    assert _line(1, 0.0, radio).hop_diameter() == 0


def test_hop_diameter_of_a_disconnected_field_is_none():
    radio = FreeSpacePathLoss(tx_power_dbm=14.0)
    reach = _half_delivery_range_m(radio)
    assert _line(3, 1.5 * reach, radio).hop_diameter() is None


def test_coverage_times_first_full_settled_and_drops():
    times = [0.0, 1.0, 2.0, 3.0, 4.0]
    first, settled, drops = coverage_times(times, [0.5, 1.0, 0.9, 1.0, 1.0])
    assert (first, settled, drops) == (1.0, 3.0, 1)


def test_coverage_times_full_from_the_start_never_dropped():
    assert coverage_times([0.0, 1.0], [1.0, 1.0]) == (0.0, 0.0, 0)


def test_coverage_times_never_full():
    assert coverage_times([0.0, 1.0, 2.0], [0.2, 0.9, 0.99]) == (None, None, 0)


def test_coverage_times_full_but_lost_by_the_end_has_not_settled():
    first, settled, drops = coverage_times([0.0, 1.0, 2.0], [1.0, 1.0, 0.9])
    assert (first, settled, drops) == (0.0, None, 1)


def test_ranges_are_static_fields():
    # Cold-start convergence of a deployed field: nothing moves, so a route
    # lost later is not a radio driving away. What does cost it is not
    # established (see the module docstring).
    assert RANGES.mobile_fraction == (0.0, 0.0)
    for seed in range(5):
        assert draw_field(seed, RANGES).mobile_count == 0


def test_schedules_keep_i_max_ten_times_i_min_and_include_the_default():
    assert all(i_max == 10 * i_min for i_min, i_max in SCHEDULES_MS)
    assert (200, 2000) in SCHEDULES_MS


def test_a_one_hop_field_converges_within_a_few_i_min():
    draw = draw_field(3, RANGES)
    assert draw.hop_diameter() == 1
    run = run_field(draw, (200, 2000), end_s=10.0)
    assert run.diameter == 1
    assert run.nodes == draw.node_count
    assert run.first_full_s is not None and run.first_full_s <= 5 * 0.2
    assert run.settled_s is not None
    assert run.frames_per_radio_s > 0.0


def test_a_slower_schedule_converges_slower_on_the_same_field():
    draw = draw_field(0, RANGES)
    fast = run_field(draw, (50, 500), end_s=20.0)
    slow = run_field(draw, (1000, 10_000), end_s=20.0)
    assert fast.first_full_s is not None and slow.first_full_s is not None
    assert fast.first_full_s < slow.first_full_s
    # And it pays for it on the air.
    assert fast.frames_per_radio_s > slow.frames_per_radio_s


def test_the_same_seed_and_schedule_measure_the_same():
    draw = draw_field(1, RANGES)
    assert run_field(draw, (200, 2000), end_s=5.0) == run_field(
        draw, (200, 2000), end_s=5.0
    )


def test_run_field_passes_its_mac_seed_to_the_routers_schedule():
    draw = draw_field(1, RANGES)
    fixed = run_field(draw, (200, 2000), end_s=10.0, mac_seed=FIXED_MACS)
    drawn = [
        run_field(draw, (200, 2000), end_s=10.0, mac_seed=m) for m in (1, 1001, 5001)
    ]
    # Same field, same channel seed: only the OGM schedule differs.
    assert any(d != fixed for d in drawn)


def test_the_sweep_draws_each_seeds_ogm_schedule_from_that_seed():
    # wf-zywu: with the fixed MACs every seed ran each node on one schedule.
    schedule = (200, 2000)
    runs, _ = run_sweep(seeds=range(3), schedules=(schedule,), end_s=10.0)
    assert runs == [
        run_field(draw_field(s, RANGES), schedule, end_s=10.0, mac_seed=s)
        for s in range(3)
    ]


def test_mac_offset_picks_another_schedule_for_every_seed():
    schedule = (200, 2000)
    runs, _ = run_sweep(
        seeds=range(2), schedules=(schedule,), end_s=10.0, mac_offset=1000
    )
    assert runs == [
        run_field(draw_field(s, RANGES), schedule, end_s=10.0, mac_seed=s + 1000)
        for s in range(2)
    ]


def _conv(seed: int, trickle, first, settled, diameter=1) -> Convergence:
    return Convergence(
        seed=seed,
        nodes=10,
        diameter=diameter,
        trickle_ms=trickle,
        first_full_s=first,
        settled_s=settled,
        drops=0,
        frames_per_radio_s=1.0,
    )


def test_summary_counts_unsettled_runs_and_censors_them_above_every_time():
    runs = [
        _conv(0, (200, 2000), 0.4, 0.4),
        _conv(1, (200, 2000), 0.5, None),
        _conv(2, (200, 2000), None, None),
    ]
    (row,) = summarise(runs)
    assert row.trickle_ms == (200, 2000)
    assert row.runs == 3
    assert row.never_full == 1
    assert row.unsettled == 2
    # Censored runs sort above every measured time, so the median of
    # (0.4, inf, inf) is inf, not 0.4.
    assert row.median_settled_s == math.inf
    assert row.median_first_full_s == 0.5


def test_summary_rows_by_schedule_and_diameter():
    runs = [
        _conv(0, (50, 500), 0.1, 0.1, diameter=1),
        _conv(1, (50, 500), 0.4, 0.4, diameter=3),
        _conv(0, (200, 2000), 0.4, 0.4, diameter=1),
    ]
    rows = summarise(runs, by_diameter=True)
    assert [(r.trickle_ms, r.diameter) for r in rows] == [
        ((50, 500), 1),
        ((50, 500), 3),
        ((200, 2000), 1),
    ]


def test_showcase_exports_one_table_row_per_schedule():
    runs, skipped = run_sweep(
        seeds=range(2), schedules=((50, 500), (200, 2000)), end_s=10.0
    )
    assert skipped == []
    assert len(runs) == 4
    data = showcase_dict(showcase(runs, seeds=2))
    assert data["slug"] == "convergence-sweep"
    assert [row[0] for row in data["table"][1:]] == ["50–500 ms", "200–2000 ms"]


def _depth_runs() -> list[Convergence]:
    """At the default schedule: MIN_MEDIAN_FIELDS fields each at depths 1 and
    3, and one lone field at depth 4."""
    runs = [
        _conv(i, (200, 2000), 0.4, 0.4, diameter=1) for i in range(MIN_MEDIAN_FIELDS)
    ]
    runs += [
        _conv(MIN_MEDIAN_FIELDS + i, (200, 2000), 1.6, 1.6, diameter=3)
        for i in range(MIN_MEDIAN_FIELDS)
    ]
    runs.append(_conv(99, (200, 2000), 4.5, 4.5, diameter=4))
    return runs


def test_depth_headline_skips_a_bin_too_small_to_take_a_median_of():
    # A depth bin of one field is one run, not a median: the deep end of the
    # headline is the deepest bin with at least MIN_MEDIAN_FIELDS fields.
    assert MIN_MEDIAN_FIELDS >= 3
    data = showcase_dict(showcase(_depth_runs(), seeds=2 * MIN_MEDIAN_FIELDS + 1))
    depth = data["headlines"][1]
    assert depth["value"] == "0.4 s → 1.6 s"
    # Each end says how many fields its median is over.
    assert f"1 hop deep ({MIN_MEDIAN_FIELDS} fields)" in depth["label"]
    assert f"3 hops deep ({MIN_MEDIAN_FIELDS} fields)" in depth["label"]
    assert "4 hops" not in depth["label"]


@pytest.mark.parametrize("one_hop_fields", [MIN_MEDIAN_FIELDS - 1, MIN_MEDIAN_FIELDS])
def test_depth_headline_says_so_when_it_has_to_quote_small_bins(one_hop_fields):
    # With fewer than two depths at the floor there is nothing to compare, so
    # the headline spans every depth and must not claim small ones are left out.
    runs = [_conv(i, (200, 2000), 0.4, 0.4, diameter=1) for i in range(one_hop_fields)]
    runs.append(_conv(99, (200, 2000), 4.5, 4.5, diameter=4))
    depth = showcase_dict(showcase(runs, seeds=len(runs)))["headlines"][1]
    assert depth["value"] == "0.4 s → 4.5 s"
    assert "4 hops deep (1 field)" in depth["label"]
    assert "in the chart only" not in depth["detail"]
    assert (
        f"fewer than two depths had {MIN_MEDIAN_FIELDS} fields, so every depth counts"
        in depth["detail"]
    )


def test_depth_chart_caption_gives_each_depths_field_count():
    data = showcase_dict(showcase(_depth_runs(), seeds=2 * MIN_MEDIAN_FIELDS + 1))
    caption = data["charts"][0]["caption"]
    n = MIN_MEDIAN_FIELDS
    assert f"Fields at depth 1, 3, 4: {n}, {n}, 1." in caption


def test_method_says_the_fastest_schedule_is_at_the_sampling_floor():
    data = showcase_dict(showcase(_depth_runs(), seeds=11))
    assert "sampling floor" in data["method"]
