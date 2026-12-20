"""Link-quality forecasting (wf-9): the pure, numpy-only half.

Series here are built by hand, so each test states the exact history that
produces the rows or the number it asserts.
"""

from __future__ import annotations

import math

import numpy as np
import pytest
from wayfinder_ml import link_trend
from wayfinder_ml.link_trend import (
    FEATURES,
    BinnedForecaster,
    LinkSeries,
    score,
    windows,
)

NAN = math.nan
_Q = FEATURES.index("quality")
_DQ = FEATURES.index("quality_trend")
_TQ = FEATURES.index("tq")
_DTQ = FEATURES.index("tq_trend")
_RATE = FEATURES.index("frame_rate")


def _series(quality, *, tq=None, frames=None, delivery=None) -> LinkSeries:
    """A series over `len(quality)` whole seconds, with the other columns
    defaulted to something unremarkable."""
    n = len(quality)
    return LinkSeries(
        node="a",
        neighbor="b",
        quality=np.asarray(quality, dtype=float),
        tq=np.asarray(tq if tq is not None else [0.5] * n, dtype=float),
        frames=np.asarray(frames if frames is not None else range(n), dtype=float),
        delivery=np.asarray(
            delivery if delivery is not None else [i / 100 for i in range(n)],
            dtype=float,
        ),
    )


# --- windows ------------------------------------------------------------------


def test_windows_pair_the_present_with_the_delivery_horizon_seconds_later() -> None:
    """Row at second t reads the router's view at t and is labelled with the
    link's noiseless delivery at t + horizon; `present` is the delivery at t,
    the floor no observation of the present can beat."""
    s = _series([0.1 * i for i in range(10)], delivery=[i / 10 for i in range(10)])
    w = windows(s, horizon_s=3, history_s=2)

    # t runs from history_s (2) to the last second with a label (9 - 3 = 6).
    assert w.t_s.tolist() == [2, 3, 4, 5, 6]
    assert w.target.tolist() == pytest.approx([0.5, 0.6, 0.7, 0.8, 0.9])
    assert w.present.tolist() == pytest.approx([0.2, 0.3, 0.4, 0.5, 0.6])
    assert w.features[:, _Q].tolist() == pytest.approx([0.2, 0.3, 0.4, 0.5, 0.6])


def test_windows_trends_are_the_change_over_the_history() -> None:
    s = _series(
        [0.9, 0.8, 0.6, 0.3, 0.3],
        tq=[0.2, 0.2, 0.4, 0.8, 0.8],
        frames=[0, 5, 10, 20, 40],
    )
    w = windows(s, horizon_s=1, history_s=2)

    # Rows at t = 2 and t = 3.
    assert w.features[:, _DQ].tolist() == pytest.approx([0.6 - 0.9, 0.3 - 0.8])
    assert w.features[:, _DTQ].tolist() == pytest.approx([0.4 - 0.2, 0.8 - 0.2])
    # Frames heard per second over the history.
    assert w.features[:, _RATE].tolist() == pytest.approx([10 / 2, 15 / 2])


def test_windows_skip_an_instant_the_router_held_no_row_for() -> None:
    """A link missing from the router's table (NaN) at t or at t - history
    yields no row: inventing a value would teach the forecaster a quality
    the router never reported."""
    s = _series([0.5, NAN, 0.5, 0.5, 0.5, NAN, 0.5, 0.5])
    w = windows(s, horizon_s=1, history_s=2)
    # t=2: t-2=0 ok. t=3: t-2=1 missing. t=4: ok. t=5: missing. t=6: ok
    # (t-2=4). t=7 would need delivery at 8.
    assert w.t_s.tolist() == [2, 4, 6]


def test_windows_rejects_a_non_positive_horizon_or_history() -> None:
    s = _series([0.5] * 5)
    with pytest.raises(ValueError):
        windows(s, horizon_s=0, history_s=1)
    with pytest.raises(ValueError):
        windows(s, horizon_s=1, history_s=0)


def test_windows_of_a_series_too_short_for_one_row_is_empty() -> None:
    w = windows(_series([0.5] * 3), horizon_s=2, history_s=2)
    assert w.features.shape == (0, len(FEATURES))
    assert len(w.target) == len(w.present) == len(w.t_s) == 0


def test_concat_joins_windows_in_order() -> None:
    a = windows(_series([0.1] * 5), horizon_s=1, history_s=1)
    b = windows(_series([0.9] * 4), horizon_s=1, history_s=1)
    both = link_trend.concat([a, b])
    assert len(both.target) == len(a.target) + len(b.target)
    assert both.features[0, _Q] == pytest.approx(0.1)
    assert both.features[-1, _Q] == pytest.approx(0.9)


def test_concat_of_nothing_is_empty() -> None:
    assert link_trend.concat([]).features.shape == (0, len(FEATURES))


# --- the forecaster -------------------------------------------------------------


def test_binned_forecaster_predicts_each_bins_mean() -> None:
    """A step: quality below 0.5 is followed by delivery 0.2, above it by
    0.8. A two-bin forecaster on quality must recover both levels."""
    q = np.linspace(0.0, 1.0, 100)
    features = np.zeros((100, len(FEATURES)))
    features[:, _Q] = q
    target = np.where(q < 0.5, 0.2, 0.8)

    f = BinnedForecaster.fit(features, target, columns=("quality",), bins=2)
    probe = np.zeros((2, len(FEATURES)))
    probe[:, _Q] = [0.1, 0.9]
    assert f.predict(probe).tolist() == pytest.approx([0.2, 0.8])


def test_binned_forecaster_uses_a_second_column_only_when_given_it() -> None:
    """The trend splits rows that quality alone cannot: same quality, rising
    links end up at 0.9 and falling ones at 0.1."""
    rng = np.random.default_rng(0)
    features = np.zeros((400, len(FEATURES)))
    features[:, _Q] = rng.uniform(0.4, 0.6, 400)
    features[:, _DQ] = np.where(np.arange(400) % 2 == 0, 0.2, -0.2)
    target = np.where(features[:, _DQ] > 0, 0.9, 0.1)

    present_only = BinnedForecaster.fit(features, target, columns=("quality",), bins=4)
    with_trend = BinnedForecaster.fit(
        features, target, columns=("quality", "quality_trend"), bins=4
    )
    assert np.abs(present_only.predict(features) - target).mean() > 0.3
    assert np.abs(with_trend.predict(features) - target).mean() < 1e-9


def test_binned_forecaster_falls_back_to_the_training_mean_in_an_empty_bin() -> None:
    features = np.zeros((4, len(FEATURES)))
    features[:, _Q] = [0.0, 0.0, 1.0, 1.0]
    features[:, _TQ] = [0.0, 0.0, 1.0, 1.0]
    target = np.array([0.0, 0.0, 1.0, 1.0])
    f = BinnedForecaster.fit(features, target, columns=("quality", "tq"), bins=2)

    # Low quality with high TQ never occurred in training.
    probe = np.zeros((1, len(FEATURES)))
    probe[0, _Q] = 0.0
    probe[0, _TQ] = 1.0
    assert f.predict(probe).tolist() == pytest.approx([0.5])


def test_binned_forecaster_rejects_an_unknown_column() -> None:
    with pytest.raises(ValueError, match="rssi"):
        BinnedForecaster.fit(
            np.zeros((2, len(FEATURES))), np.zeros(2), columns=("rssi",), bins=2
        )


def test_forecaster_predictions_stay_in_the_unit_interval() -> None:
    rng = np.random.default_rng(1)
    features = rng.uniform(-1, 1, (200, len(FEATURES)))
    target = rng.uniform(0, 1, 200)
    f = BinnedForecaster.fit(features, target, columns=("quality", "tq"), bins=5)
    p = f.predict(rng.uniform(-3, 3, (50, len(FEATURES))))
    assert ((p >= 0) & (p <= 1)).all()


# --- scoring ----------------------------------------------------------------------


def test_score_splits_error_between_links_that_moved_and_links_that_did_not() -> None:
    """A row moved when its delivery changed by at least `moving` over the
    horizon. That split is the question wf-9 asks: a forecaster earns its
    place on the moving rows, not on the still ones."""
    target = np.array([0.9, 0.9, 0.2, 0.5])
    present = np.array([0.9, 0.85, 0.9, 0.55])
    predicted = np.array([0.8, 0.9, 0.6, 0.5])
    s = score(predicted, target, present, moving=0.1)

    assert s.rows == 4
    assert s.moving_rows == 1  # only row 2 moved by >= 0.1
    assert s.mae == pytest.approx((0.1 + 0.0 + 0.4 + 0.0) / 4)
    assert s.mae_moving == pytest.approx(0.4)
    assert s.mae_still == pytest.approx(0.1 / 3)


def test_score_with_no_moving_rows_reports_nan_for_them() -> None:
    s = score(np.array([0.5]), np.array([0.5]), np.array([0.5]))
    assert s.moving_rows == 0
    assert math.isnan(s.mae_moving)


# --- the comparison ---------------------------------------------------------------


def test_evaluate_scores_every_forecaster_and_the_present_truth() -> None:
    """Held-out series are scored by each of `FORECASTERS`, fitted on the
    training series alone, and by the link's own noiseless delivery at t:
    the floor no estimate of the present can beat."""
    train = [_series([0.1 * (i % 10) for i in range(30)])]
    test = [_series([0.05 * (i % 20) for i in range(30)])]
    result = link_trend.evaluate(train, test, horizon_s=2, history_s=3)

    assert set(result) == {"present truth", *link_trend.FORECASTERS}
    rows = len(windows(test[0], horizon_s=2, history_s=3).target)
    assert all(s.rows == rows for s in result.values())
    assert result["present truth"].mae == pytest.approx(0.02)


def test_windows_read_no_row_before_the_warmup() -> None:
    w = windows(_series([0.5] * 10), horizon_s=1, history_s=2, warmup_s=5)
    assert w.t_s.tolist() == [5, 6, 7, 8]


# --- geometry (wf-w4ct) -------------------------------------------------------------


def _geo_columns() -> tuple[int, int]:
    return FEATURES.index("distance"), FEATURES.index("loss_ahead_db")


def _with_geometry(s: LinkSeries, offset, velocity) -> LinkSeries:
    import dataclasses

    n = len(s.delivery)
    return dataclasses.replace(
        s,
        offset=np.tile(np.asarray(offset, dtype=float), (n, 1)),
        velocity=np.tile(np.asarray(velocity, dtype=float), (n, 1)),
    )


def test_windows_read_the_neighbours_distance_and_the_loss_its_course_adds() -> None:
    """`distance` is how far the neighbour is at t. `loss_ahead_db` is the
    free-space path loss its relative course adds by t + horizon if neither
    radio turns: 20·log10(d_ahead / d_now). Here a neighbour 100 m off and
    opening at 10 m/s is 150 m off 5 s later."""
    s = _with_geometry(_series([0.5] * 10), [100.0, 0.0, 0.0], [10.0, 0.0, 0.0])
    w = windows(s, horizon_s=5, history_s=2)
    _DIST, _LOSS = _geo_columns()

    assert len(w.t_s) > 0
    assert w.features[:, _DIST].tolist() == pytest.approx([100.0] * len(w.t_s))
    assert w.features[:, _LOSS].tolist() == pytest.approx(
        [20 * math.log10(1.5)] * len(w.t_s)
    )


def test_loss_ahead_is_negative_for_a_closing_neighbour_and_floored_at_one_metre() -> (
    None
):
    """A neighbour that will pass right over the node gains signal; the
    projection is floored at 1 m like `FreeSpacePathLoss.path_loss_db`."""
    s = _with_geometry(_series([0.5] * 10), [50.0, 0.0, 0.0], [-10.0, 0.0, 0.0])
    w = windows(s, horizon_s=5, history_s=2)
    _, _LOSS = _geo_columns()
    assert w.features[0, _LOSS] == pytest.approx(20 * math.log10(1 / 50))


def test_windows_of_a_series_without_geometry_leave_its_columns_nan() -> None:
    w = windows(_series([0.5] * 10), horizon_s=1, history_s=2)
    _DIST, _LOSS = _geo_columns()
    assert np.isnan(w.features[:, _DIST]).all()
    assert np.isnan(w.features[:, _LOSS]).all()
    assert not np.isnan(w.features[:, _Q]).any()


def test_evaluate_adds_the_geometry_forecasters_only_when_every_series_has_geometry() -> (
    None
):
    plain = _series([0.1 * (i % 10) for i in range(30)])
    located = _with_geometry(plain, [100.0, 0.0, 0.0], [1.0, 0.0, 0.0])

    without = link_trend.evaluate([plain], [located], horizon_s=2, history_s=3)
    assert set(without) == {"present truth", *link_trend.FORECASTERS}

    with_geo = link_trend.evaluate([located], [located], horizon_s=2, history_s=3)
    assert set(with_geo) == {
        "present truth",
        *link_trend.FORECASTERS,
        *link_trend.GEOMETRY_FORECASTERS,
    }


def test_a_geometry_forecaster_sees_a_link_turn_that_its_history_cannot() -> None:
    """Same quality and the same past on every link; only the neighbour's
    course says whether the link is about to open or close. `quality` alone
    can do no better than the mean; quality + loss ahead gets it exactly."""
    n = 20
    series = []
    for k in range(40):
        closing = k % 2 == 0
        future = 0.9 if closing else 0.1
        delivery = [0.5] * 10 + [future] * (n - 10)
        s = _series([0.5] * n, delivery=delivery)
        series.append(
            _with_geometry(s, [200.0, 0.0, 0.0], [-10.0 if closing else 10.0, 0.0, 0.0])
        )
    train, test = series[:20], series[20:]
    # Rows at t = 5..9 see the turn at t + 5 >= 10.
    result = link_trend.evaluate(train, test, horizon_s=5, history_s=2, warmup_s=5)
    rows_t = windows(test[0], horizon_s=5, history_s=2, warmup_s=5).t_s
    assert rows_t.min() == 5

    assert result["quality"].mae > 0.3
    assert result["quality + loss ahead"].mae < 1e-9


def test_the_router_columns_come_first_and_all_five_reads_only_them() -> None:
    """Geometry is appended, so a router-only forecaster's columns keep their
    indices, and `all five` stays the five a node holds today."""
    assert link_trend.FEATURES[:5] == link_trend.ROUTER_FEATURES
    assert link_trend.FORECASTERS["all five"][0] == link_trend.ROUTER_FEATURES
