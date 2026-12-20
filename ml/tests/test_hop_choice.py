"""Does a link forecast change the next hop (wf-u1k6)? The pure half.

Routes, series and deliveries are built by hand, so each test states the
exact field that produces the choice or the number it asserts.
"""

from __future__ import annotations

import math

import numpy as np
import pytest
from wayfinder_ml import hop_choice
from wayfinder_ml.hop_choice import Choice, Route, choices, picks, reclamp, summarise
from wayfinder_ml.link_trend import FEATURES, LinkSeries

N = 12
"""Seconds in every hand-built episode."""


def _series(node: str, neighbor: str, quality: float, delivery) -> LinkSeries:
    return LinkSeries(
        node=node,
        neighbor=neighbor,
        quality=np.full(N, quality),
        tq=np.full(N, quality),
        frames=np.arange(N, dtype=float),
        delivery=np.asarray(delivery, dtype=float),
    )


def _flat(p: float) -> np.ndarray:
    return np.full(N, p)


def _field():
    """`a` reaches `d` through `b` or `c`. `a`-`b` is perfect until second 6
    and then halves; `a`-`c` is 0.8 throughout. Both relays reach `d`
    perfectly. So at t = 3 with a 5 s horizon, `b` is the better hop now
    and `c` the better one ahead."""
    ab = [1.0] * 6 + [0.5] * 6
    delivery = {
        ("a", "b"): np.asarray(ab),
        ("b", "a"): np.asarray(ab),
        ("a", "c"): _flat(0.8),
        ("c", "a"): _flat(0.8),
        ("b", "d"): _flat(1.0),
        ("d", "b"): _flat(1.0),
        ("c", "d"): _flat(1.0),
        ("d", "c"): _flat(1.0),
    }
    series = [
        _series("a", "b", 0.9, ab),
        _series("a", "c", 0.8, _flat(0.8)),
    ]
    return delivery, series


def _route(t: int = 3, router: str = "b") -> Route:
    return Route(
        t_s=t,
        node="a",
        dest="d",
        neighbors=("b", "c"),
        tq=(0.85, 0.75),
        router=router,
    )


# --- reclamp ------------------------------------------------------------------


def test_reclamp_replaces_a_binding_local_clamp_with_the_forecast() -> None:
    """The router clamps a path's TQ at its link quality to the neighbour.
    Where that clamp binds (`tq >= quality`), the onward path is at least as
    good as the link, so the forecast stands in for the whole path. Where it
    does not, the onward path limits it and the forecast can only lower it."""
    tq = np.array([0.6, 0.4, 0.4])
    quality = np.array([0.6, 0.9, 0.9])
    forecast = np.array([0.8, 0.7, 0.2])
    assert reclamp(tq, quality, forecast).tolist() == pytest.approx([0.8, 0.4, 0.2])


# --- choices ------------------------------------------------------------------


def test_choices_price_each_candidate_by_its_true_etx_now_and_ahead() -> None:
    delivery, series = _field()
    [c] = choices([_route()], series, delivery, horizon_s=5, history_s=2)

    assert (c.node, c.dest, c.t_s) == ("a", "d", 3)
    assert c.neighbors == ("b", "c")
    assert c.router == 0
    # Now: 1/1 + 1 via b, 1/0.8 + 1 via c. Ahead (t = 8): 1/0.5 + 1 via b.
    assert c.cost_now.tolist() == pytest.approx([2.0, 2.25])
    assert c.cost_ahead.tolist() == pytest.approx([3.0, 2.25])
    assert c.quality.tolist() == pytest.approx([0.9, 0.8])
    assert c.tq.tolist() == pytest.approx([0.85, 0.75])
    assert c.features.shape == (2, len(FEATURES))


def test_choices_skip_a_route_with_one_candidate() -> None:
    """With one candidate there is nothing to choose, and counting it would
    report the topology's shape as the policy's skill."""
    delivery, series = _field()
    route = Route(t_s=3, node="a", dest="d", neighbors=("b",), tq=(0.85,), router="b")
    assert choices([route], series, delivery, horizon_s=5, history_s=2) == []


def test_choices_skip_a_route_whose_candidate_link_has_no_row() -> None:
    """A candidate the router held no link row for at t (or t - history)
    cannot be forecast, and a policy scored without it would be choosing from
    a different set than the router did."""
    delivery, series = _field()
    gap = series[1].quality.copy()
    gap[1] = math.nan  # t - history for t = 3
    series[1] = LinkSeries(
        node="a",
        neighbor="c",
        quality=gap,
        tq=series[1].tq,
        frames=series[1].frames,
        delivery=series[1].delivery,
    )
    assert choices([_route()], series, delivery, horizon_s=5, history_s=2) == []


def test_choices_skip_a_route_past_the_last_labelled_second() -> None:
    delivery, series = _field()
    assert choices([_route(t=N - 3)], series, delivery, horizon_s=5, history_s=2) == []


# --- picks and summarise -----------------------------------------------------------


class _Constant:
    """A forecaster that forecasts the same delivery for each candidate, in
    candidate order, whatever the row says."""

    def __init__(self, *values: float) -> None:
        self.values = np.asarray(values)

    def predict(self, features: np.ndarray) -> np.ndarray:
        return self.values[: len(features)]


def _choice(**kw) -> Choice:
    base = {
        "t_s": 3,
        "node": "a",
        "dest": "d",
        "neighbors": ("b", "c"),
        "tq": np.array([0.85, 0.75]),
        "quality": np.array([0.9, 0.8]),
        "router": 0,
        "cost_now": np.array([2.0, 2.25]),
        "cost_ahead": np.array([3.0, 2.25]),
        "features": np.zeros((2, len(FEATURES))),
    }
    base.update(kw)
    return Choice(**base)


def test_picks_take_the_router_the_present_truth_and_each_forecaster() -> None:
    rows = [_choice()]
    chosen = picks(rows, {"sees it coming": _Constant(0.5, 0.8)})

    assert chosen["router"].tolist() == [0]
    assert chosen["present truth"].tolist() == [0]
    # Neither clamp binds (tq < quality), so the forecast can only lower
    # each path: min(0.85, 0.5) = 0.5 via b, min(0.75, 0.8) = 0.75 via c.
    assert chosen["sees it coming"].tolist() == [1]


def test_summarise_scores_against_the_best_candidate_ahead() -> None:
    rows = [
        _choice(),
        _choice(cost_ahead=np.array([2.0, 2.5])),
        _choice(cost_ahead=np.array([math.inf, 3.0])),
    ]
    s = summarise(rows, np.array([0, 0, 0]))

    assert s.rows == 3
    assert s.best == 1
    # Row 0 regrets 0.75, row 1 nothing; row 2 picked a dead end, which is
    # counted apart rather than swallowing the mean.
    assert s.dead_ends == 1
    assert s.regret == pytest.approx(0.375)
    assert s.floor == pytest.approx(2.125)


def test_summarise_leaves_out_rows_with_no_route_ahead() -> None:
    rows = [_choice(cost_ahead=np.array([math.inf, math.inf])), _choice()]
    s = summarise(rows, np.array([1, 1]))
    assert s.rows == 1
    assert s.best == 1
    assert s.regret == 0.0


def test_summarise_on_no_rows_is_nan_not_an_error() -> None:
    s = summarise([], np.zeros(0, dtype=int))
    assert s.rows == 0
    assert math.isnan(s.regret)


def test_module_names_its_policies_in_report_order() -> None:
    assert hop_choice.ROUTER == "router"
    assert hop_choice.PRESENT_TRUTH == "present truth"
