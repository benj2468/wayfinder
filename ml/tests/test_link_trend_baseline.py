"""Link-quality forecasting (wf-9): the half that drives a real simulation.

Skipped where SimPy or the PyO3 extension are absent, like
`test_end_to_end.py`.
"""

from __future__ import annotations

import math

import numpy as np
import pytest

pytest.importorskip("simpy")
pytest.importorskip("wayfinder_py")

from wayfinder_ml import link_trend_baseline
from wayfinder_sim.randomise import FieldRanges, draw_field

_SMALL = FieldRanges(nodes=(3, 3), side_m=(300.0, 300.0), mobile_fraction=(1.0, 1.0))


def test_collect_records_each_link_the_router_holds_against_its_noiseless_delivery() -> (
    None
):
    field = draw_field(0, _SMALL)
    series = link_trend_baseline.collect(field, duration_s=8)

    assert series, "three radios 300 m apart should hear each other"
    for s in series:
        assert s.node != s.neighbor
        assert len(s.quality) == len(s.delivery) == len(s.tq) == len(s.frames) == 9
        for t in range(9):
            assert s.delivery[t] == pytest.approx(
                field.delivery_at(s.node, s.neighbor, t)
            )
        seen = s.quality[~np.isnan(s.quality)]
        assert len(seen) > 0
        assert ((seen >= 0) & (seen <= 1)).all()
        # Second 0 is before the first frame: the router holds nothing yet.
        assert math.isnan(s.quality[0])


def test_collect_is_deterministic_for_a_seed() -> None:
    a = link_trend_baseline.collect(draw_field(1, _SMALL), duration_s=5)
    b = link_trend_baseline.collect(draw_field(1, _SMALL), duration_s=5)
    assert [(s.node, s.neighbor) for s in a] == [(s.node, s.neighbor) for s in b]
    for x, y in zip(a, b):
        np.testing.assert_array_equal(x.quality, y.quality)
        np.testing.assert_array_equal(x.frames, y.frames)


def test_report_prints_one_line_per_forecaster_and_horizon() -> None:
    series = link_trend_baseline.collect(draw_field(0, _SMALL), duration_s=30)
    text = link_trend_baseline.report(series, series, horizons_s=(2, 5), history_s=3)
    for h in (2, 5):
        for name in ("present truth", *link_trend_baseline.link_trend.FORECASTERS):
            assert f"| {h} | {name} |" in text


def test_main_refuses_train_and_test_seeds_that_overlap() -> None:
    """A shared episode would score memory, not forecasting."""
    with pytest.raises(SystemExit):
        link_trend_baseline.main(["--train-seeds", "0:2", "--test-seeds", "1:3"])
