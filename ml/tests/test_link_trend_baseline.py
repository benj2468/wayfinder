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


def test_collect_records_each_link_the_router_holds_against_its_average_delivery() -> (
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
                field.average_delivery(s.node, s.neighbor, t)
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


# --- geometry (wf-w4ct) -------------------------------------------------------------


def _moving_pair_field():
    return draw_field(
        2,
        FieldRanges(
            nodes=(2, 2),
            side_m=(200.0, 200.0),
            mobile_fraction=(1.0, 1.0),
            speed_m_s=(5.0, 5.0),
        ),
    )


def test_collect_records_true_relative_geometry_when_gnss_is_perfect() -> None:
    """With no GNSS error, `offset` is the neighbour's position minus the
    node's and `velocity` the difference of their velocities, read off the
    mobility models at each second."""
    field = _moving_pair_field()
    series = link_trend_baseline.collect(
        field, duration_s=6, gnss=link_trend_baseline.Gnss(0.0, 0.0)
    )
    assert series
    pos = dict(zip(field.names, field.mobilities))
    for s in series:
        assert s.offset is not None and s.velocity is not None
        assert s.offset.shape == s.velocity.shape == (7, 3)
        for t in range(1, 7):
            a, b = pos[s.node].position(t), pos[s.neighbor].position(t)
            assert s.offset[t].tolist() == pytest.approx(
                [b.x - a.x, b.y - a.y, b.z - a.z]
            )
            # Each radio moves at 5 m/s, so the pair's closing speed is at
            # most 10 m/s.
            assert np.linalg.norm(s.velocity[t]) <= 10.0 + 1e-6


def test_collect_velocity_matches_the_route_between_waypoints() -> None:
    field = _moving_pair_field()
    series = link_trend_baseline.collect(
        field, duration_s=4, gnss=link_trend_baseline.Gnss(0.0, 0.0)
    )
    pos = dict(zip(field.names, field.mobilities))
    s = series[0]
    t = 2
    dt = 1e-3

    def rel(at: float) -> np.ndarray:
        a, b = pos[s.node].position(at), pos[s.neighbor].position(at)
        return np.array([b.x - a.x, b.y - a.y, b.z - a.z])

    expected = (rel(t) - rel(t - dt)) / dt
    np.testing.assert_allclose(s.velocity[t], expected, atol=1e-3)


def test_collect_adds_gnss_error_of_the_stated_size_and_is_deterministic() -> None:
    field = _moving_pair_field()
    gnss = link_trend_baseline.Gnss(position_sigma_m=3.0, velocity_sigma_m_s=0.2)
    truth = link_trend_baseline.collect(
        field, duration_s=40, gnss=link_trend_baseline.Gnss(0.0, 0.0)
    )
    a = link_trend_baseline.collect(field, duration_s=40, gnss=gnss)
    b = link_trend_baseline.collect(field, duration_s=40, gnss=gnss)

    for x, y in zip(a, b):
        np.testing.assert_array_equal(x.offset, y.offset)
        np.testing.assert_array_equal(x.velocity, y.velocity)
    err = np.concatenate(
        [x.offset[1:, :2] - t.offset[1:, :2] for x, t in zip(a, truth)]
    )
    # Two receivers' independent errors: the offset's error per axis has
    # sigma 3 * sqrt(2) ~ 4.2 m. Only the horizontal axes are perturbed.
    assert 3.0 < err.std() < 5.5
    assert all((x.offset[:, 2] == t.offset[:, 2]).all() for x, t in zip(a, truth))
