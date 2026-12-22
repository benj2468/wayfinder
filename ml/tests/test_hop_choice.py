"""Does a link forecast change the next hop (wf-u1k6)? The pure half.

Routes, series and deliveries are built by hand, so each test states the
exact field that produces the choice or the number it asserts.
"""

from __future__ import annotations

import math

import numpy as np
import pytest
from wayfinder_ml import hop_choice, oracle
from wayfinder_ml.hop_choice import (
    Choice,
    Route,
    bypasses,
    choices,
    picks,
    reclamp,
    summarise,
)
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


def test_choices_price_each_candidate_in_the_cost_they_are_handed() -> None:
    """wf-8vpj: priced by `-ln p`, a candidate's cost is minus the log of
    the delivery its whole path gives, since no hop re-sends a lost frame."""
    delivery, series = _field()
    [c] = choices(
        [_route()],
        series,
        delivery,
        horizon_s=5,
        history_s=2,
        cost=oracle.delivery_cost,
    )

    # Now: perfect via b, 0.8 then perfect via c. Ahead: 0.5 via b.
    assert c.cost_now.tolist() == pytest.approx([0.0, -math.log(0.8)])
    assert c.cost_ahead.tolist() == pytest.approx([-math.log(0.5), -math.log(0.8)])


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
        "delivery_now": np.array([1.0, 0.8]),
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


def test_choices_record_each_candidate_links_delivery_now() -> None:
    delivery, series = _field()
    (row,) = choices([_route()], series, delivery, horizon_s=5, history_s=2)
    assert row.delivery_now.tolist() == [1.0, 0.8]


# --- bypasses -----------------------------------------------------------------


def _direct(router: int, cost_now, tq, quality, delivery) -> Choice:
    """`a` toward `d`, which is itself a candidate, beside relay `b`."""
    return _choice(
        dest="d",
        neighbors=("b", "d"),
        router=router,
        cost_now=np.asarray(cost_now, dtype=float),
        tq=np.asarray(tq, dtype=float),
        quality=np.asarray(quality, dtype=float),
        delivery_now=np.asarray(delivery, dtype=float),
    )


def test_bypasses_split_the_routers_regret_now_by_whether_it_skipped_the_dest() -> None:
    """A bypass is a row where the router's pick costs more than `margin`
    over the cheapest candidate now, the cheapest is the destination itself,
    and the router went through a relay instead."""
    rows = [
        # Bypassed: the direct link costs 1.1, the relay 2.1, and the
        # router's TQ through the relay reads higher.
        _direct(0, [2.1, 1.1], [0.70, 0.64], [0.74, 0.65], [0.98, 0.91]),
        # Bypassed on a TQ tie: costs 2.5 against 1.2.
        _direct(0, [2.5, 1.2], [0.64, 0.64], [0.70, 0.66], [0.96, 0.83]),
        # The router took the direct link: no regret.
        _direct(1, [2.1, 1.1], [0.60, 0.64], [0.70, 0.65], [0.97, 0.91]),
        # A miss between two relays: counted as missed, not as a bypass.
        _choice(router=1, cost_now=np.array([2.0, 3.0])),
        # Within the margin: regret 0.4, not a miss.
        _choice(router=1, cost_now=np.array([2.0, 2.4])),
    ]
    s = bypasses(rows, margin=0.5)

    assert s.rows == 5
    assert s.missed == 3
    assert s.bypassed == 2
    assert s.tq_higher == 1
    # Regret now: 1.0 + 1.3 + 0 + 1.0 + 0.4 = 3.7, of which 2.3 is bypasses.
    assert s.bypass_regret_share == pytest.approx(2.3 / 3.7)
    assert s.quality_relay == pytest.approx(0.72)
    assert s.quality_direct == pytest.approx(0.655)
    assert s.delivery_relay == pytest.approx(0.97)
    assert s.delivery_direct == pytest.approx(0.87)


def test_bypasses_on_no_rows_is_nan_not_an_error() -> None:
    s = bypasses([])
    assert s.rows == 0
    assert s.bypassed == 0
    assert math.isnan(s.bypass_regret_share)
    assert math.isnan(s.quality_direct)


# --- misses -------------------------------------------------------------------

_LN = oracle.delivery_cost
_MARGIN = -math.log(0.95)


def test_miss_kinds_split_every_miss_by_where_the_pick_and_the_best_lead() -> None:
    """wf-4n88: a bypass skips the destination for a relay; `direct taken` is
    the reverse; between two relays the miss lies in the first hop or onward,
    whichever part of the regret is larger."""
    first_hop = _choice(
        router=0,
        # Via b: link 0.5 (0.693) + onward 0; via c: link 0.9 (0.105) + 0.
        delivery_now=np.array([0.5, 0.9]),
        cost_now=np.array([_LN(0.5), _LN(0.9)]),
    )
    onward = _choice(
        router=0,
        # Both links perfect; b's onward path delivers 0.5, c's 0.9.
        delivery_now=np.array([1.0, 1.0]),
        cost_now=np.array([_LN(0.5), _LN(0.9)]),
    )
    bypass = _direct(0, [_LN(0.6), _LN(0.9)], [0.7, 0.6], [0.7, 0.6], [0.6, 0.9])
    taken = _direct(1, [_LN(0.9), _LN(0.6)], [0.6, 0.7], [0.6, 0.7], [0.9, 0.6])
    fine = _choice(
        router=0,
        delivery_now=np.array([1.0, 1.0]),
        cost_now=np.array([_LN(0.96), _LN(0.97)]),
    )

    assert hop_choice.miss_kind(first_hop, margin=_MARGIN, cost=_LN) == (
        "relay, first hop"
    )
    assert hop_choice.miss_kind(onward, margin=_MARGIN, cost=_LN) == "relay, onward"
    assert hop_choice.miss_kind(bypass, margin=_MARGIN, cost=_LN) == "bypass"
    assert hop_choice.miss_kind(taken, margin=_MARGIN, cost=_LN) == "direct taken"
    assert hop_choice.miss_kind(fine, margin=_MARGIN, cost=_LN) is None
    assert set(hop_choice.MISS_KINDS) == {
        "bypass",
        "direct taken",
        "relay, first hop",
        "relay, onward",
    }


def test_misses_date_each_miss_from_when_the_pick_last_fit() -> None:
    """In `_field`, a-b halves at second 6. At t = 8 the router still on b
    misses c by 0.47 in -ln p; at t = 5 b was the best, so the miss is 3 s
    old. A router on c at t = 3 has missed b since the run began, which
    `misses` reports as standing (`age_s is None`)."""
    delivery, series = _field()
    late = choices(
        [_route(t=8, router="b")],
        series,
        delivery,
        horizon_s=3,
        history_s=2,
        cost=_LN,
    )
    early = choices(
        [_route(t=3, router="c")],
        series,
        delivery,
        horizon_s=3,
        history_s=2,
        cost=_LN,
    )

    (m,) = hop_choice.misses(late, delivery, margin=_MARGIN, cost=_LN)
    assert m.kind == "relay, first hop"
    assert m.age_s == 3
    assert m.regret == pytest.approx(_LN(0.5) - _LN(0.8))
    assert m.first_hop == pytest.approx(0.5)
    assert m.best_first_hop == pytest.approx(0.8)
    assert m.tq_higher  # the router read 0.85 through b, 0.75 through c

    (m,) = hop_choice.misses(early, delivery, margin=_MARGIN, cost=_LN)
    assert m.age_s is None
    assert not m.tq_higher
    # It never fit, but only 3 s of the 30 s look-back existed: the run's
    # start cut it short, so it is not a standing miss.
    assert m.looked_back_s == 3
    assert not m.standing


def test_misses_look_back_no_further_than_max_age() -> None:
    delivery, series = _field()
    late = choices(
        [_route(t=8, router="b")], series, delivery, horizon_s=3, history_s=2, cost=_LN
    )
    (m,) = hop_choice.misses(late, delivery, margin=_MARGIN, cost=_LN, max_age_s=2)
    assert m.age_s is None
    # The whole 2 s look-back was there and the pick fit at none of it.
    assert m.looked_back_s == 2
    assert m.standing


def test_misses_leave_out_rows_that_are_not_misses() -> None:
    delivery, series = _field()
    rows = choices(
        [_route(t=3, router="b")], series, delivery, horizon_s=3, history_s=2, cost=_LN
    )
    assert hop_choice.misses(rows, delivery, margin=_MARGIN, cost=_LN) == []


def test_miss_kind_puts_a_dead_pick_on_the_part_that_died() -> None:
    """A pick whose link delivers nothing now has an infinite first hop; a
    pick whose link is up but which has no route onward now has an infinite
    onward part. Either way its regret is infinite."""
    dead_link = _choice(
        router=0,
        delivery_now=np.array([0.0, 0.9]),
        cost_now=np.array([math.inf, _LN(0.9)]),
    )
    dead_onward = _choice(
        router=0,
        delivery_now=np.array([0.9, 0.9]),
        cost_now=np.array([math.inf, _LN(0.9)]),
    )

    assert hop_choice.miss_kind(dead_link, margin=_MARGIN, cost=_LN) == (
        "relay, first hop"
    )
    assert hop_choice.miss_kind(dead_onward, margin=_MARGIN, cost=_LN) == (
        "relay, onward"
    )
