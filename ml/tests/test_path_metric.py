"""Would another path metric stop the router bypassing a direct link
(wf-13uq)? The pure half.

Each test builds its field by hand, so the numbers a metric ranks on can be
checked with a pencil. `HOP` is the router's whole-hop penalty, 10/255.
"""

from __future__ import annotations

import math

import numpy as np
import pytest
from wayfinder_ml import path_metric
from wayfinder_ml.hop_choice import Route, choices
from wayfinder_ml.link_trend import LinkSeries
from wayfinder_ml.path_metric import (
    BARE_PRODUCT,
    CLAMP,
    DESIGN_41,
    ECHO_WINDOW_S,
    METRICS,
    OWN_TQ,
    OWN_TQ_AGED,
    OWN_TQ_COUNTED,
    OWN_TQ_NOW,
    OWN_TQ_WINDOW,
    PRODUCT,
    PRODUCT_41,
    links_at,
    metric_picks,
    model_gap,
    own_tq_picks,
    path_values,
)

HOP = 10 / 255
N = 12


def _bypass_links(ab: float = 0.95) -> dict[tuple[str, str], tuple[float, float]]:
    """wf-13uq's typical row, in miniature: `a` reaches `d` directly over a
    link that reads 0.63 and delivers 0.88, or through `b` over a link that
    reads 0.65 and delivers `ab`. `b`-`d` reads 0.9 and is clean. The direct
    link is the cheaper path by ETX (1.14 against 2.05 at `ab` = 0.95).
    Values are `(quality, one-way delivery)`."""
    return {
        ("a", "d"): (0.63, 0.88),
        ("a", "b"): (0.65, ab),
        ("b", "d"): (0.9, 1.0),
    }


def _pick(metric: str, links) -> str:
    values = path_values(links, "d", METRICS[metric])
    step = METRICS[metric]
    return max(
        ("b", "d"),
        key=lambda k: step(values[k], *links[("a", k)]),
    )


# --- the metrics --------------------------------------------------------------


def test_clamp_takes_the_advertised_tq_less_a_hop_capped_at_the_link() -> None:
    """`min(onward - 10/255, quality)`, as `BatmanEngine` clamps it."""
    step = METRICS[CLAMP]
    assert step(1.0, 0.63, 0.88) == pytest.approx(0.63)
    assert step(0.5, 0.9, 1.0) == pytest.approx(0.5 - HOP)
    # Saturating, as the router's `saturating_sub` is.
    assert step(0.01, 0.9, 1.0) == 0.0


def test_design_41_scales_the_clamped_tq_by_the_links_one_way_delivery() -> None:
    """Design 41 §3.3: `last_tq * sqrt(echo ratio)`. The echo ratio is the
    round trip, so its root is the one-way delivery on a symmetric link,
    which is what the step is handed."""
    step = METRICS[DESIGN_41]
    assert step(1.0, 0.63, 0.88) == pytest.approx(0.63 * 0.88)
    assert step(0.5, 0.9, 0.5) == pytest.approx((0.5 - HOP) * 0.5)


def test_product_multiplies_the_onward_tq_by_the_link_and_a_hop_penalty() -> None:
    """BATMAN IV's shape: a hop costs a fraction, not a fixed 10/255."""
    step = METRICS[PRODUCT]
    assert step(0.8, 0.5, 1.0) == pytest.approx(0.8 * 0.5 * (1 - HOP))
    assert METRICS[PRODUCT_41](0.8, 0.5, 0.5) == pytest.approx(
        0.8 * 0.5 * (1 - HOP) * 0.5
    )


def test_bare_product_multiplies_with_no_hop_factor() -> None:
    """The product's composition on its own, so its share of a product's
    effect can be told from the `(1 - 10/255)` factor's."""
    assert METRICS[BARE_PRODUCT](0.8, 0.5, 0.5) == pytest.approx(0.8 * 0.5)


def test_metrics_are_named_in_report_order() -> None:
    assert tuple(METRICS) == (CLAMP, DESIGN_41, BARE_PRODUCT, PRODUCT, PRODUCT_41)


# --- path_values --------------------------------------------------------------


def test_path_values_give_each_node_its_best_path_to_the_destination() -> None:
    links = _bypass_links()
    values = path_values(links, "d", METRICS[CLAMP])
    assert values["d"] == 1.0
    assert values["b"] == pytest.approx(0.9)
    # Direct: min(1 - HOP, 0.63) = 0.63; via b: min(0.9 - HOP, 0.65) = 0.65.
    assert values["a"] == pytest.approx(0.65)


def test_path_values_follow_a_longer_path_when_it_ranks_higher() -> None:
    """`a`-`d` reads 0.3; `a`-`b`-`c`-`d` reads 0.9 throughout, which is
    worth 0.9 - 2 HOP under the clamp. The search must settle `c` and
    `b` before it can settle `a`."""
    links = {
        ("a", "d"): (0.3, 1.0),
        ("a", "b"): (0.9, 1.0),
        ("b", "c"): (0.9, 1.0),
        ("c", "d"): (0.9, 1.0),
    }
    values = path_values(links, "d", METRICS[CLAMP])
    assert values["c"] == pytest.approx(0.9)
    assert values["b"] == pytest.approx(0.9 - HOP)
    assert values["a"] == pytest.approx(0.9 - 2 * HOP)


def test_path_values_leave_out_a_node_with_no_path() -> None:
    values = path_values({("a", "b"): (0.9, 1.0)}, "d", METRICS[CLAMP])
    assert values == {"d": 1.0}


# --- the bypass ---------------------------------------------------------------


def test_clamp_takes_the_relay_whose_link_reads_stronger() -> None:
    """The bypass itself: a whole hop costs 10/255, and the relay's link
    reads 0.02 stronger, so the relay ranks 0.65 against the direct 0.63."""
    assert _pick(CLAMP, _bypass_links()) == "b"


def test_design_41_keeps_the_relay_while_its_link_delivers_more() -> None:
    """Scaling by one-way delivery ranks the relay at 0.65 x 0.95 = 0.62
    and the direct link at 0.63 x 0.88 = 0.55. The term does not price the
    extra hop, so a cleaner first hop still wins."""
    assert _pick(DESIGN_41, _bypass_links()) == "b"


def test_design_41_drops_a_relay_whose_link_loses_half() -> None:
    assert _pick(DESIGN_41, _bypass_links(ab=0.5)) == "d"


def test_a_product_prices_the_extra_hop_and_takes_the_direct_link() -> None:
    """Under a product the relay pays its link's 0.65 on top of the onward
    0.9: 0.9 x 0.65 x (1 - HOP)^2 = 0.54 against the direct 0.63 x (1 - HOP)
    = 0.61."""
    assert _pick(PRODUCT, _bypass_links()) == "d"
    assert _pick(PRODUCT_41, _bypass_links()) == "d"


def test_a_bare_product_takes_the_direct_link_too() -> None:
    """With no hop factor the relay still pays its second link: 0.9 x 0.65
    = 0.585 against the direct 0.63. Multiplying is enough here; the factor
    is not what flips it."""
    assert _pick(BARE_PRODUCT, _bypass_links()) == "d"


# --- over an episode ----------------------------------------------------------


def _series(node: str, neighbor: str, quality, delivery: float) -> LinkSeries:
    q = np.asarray(quality, dtype=float)
    return LinkSeries(
        node=node,
        neighbor=neighbor,
        quality=q,
        tq=q,
        frames=np.arange(N, dtype=float),
        delivery=np.full(N, delivery),
    )


def _episode():
    """`_bypass_links` as an episode. The reverse links deliver what the
    forward ones do, except `d`-`a`, which delivers 0.5: the ratio a step
    is handed is the root of the round trip, `sqrt(0.88 x 0.5)`. `b` loses
    its row to `d` at second 2 (NaN quality), so there `b` has no path."""
    deliveries = {
        ("a", "d"): 0.88,
        ("d", "a"): 0.5,
        ("a", "b"): 0.95,
        ("b", "a"): 0.95,
        ("b", "d"): 1.0,
        ("d", "b"): 1.0,
    }
    delivery = {e: np.full(N, p) for e, p in deliveries.items()}
    bd = np.full(N, 0.9)
    bd[2] = math.nan
    series = [
        _series("a", "d", np.full(N, 0.63), 0.88),
        _series("a", "b", np.full(N, 0.65), 0.95),
        _series("b", "d", bd, 1.0),
    ]
    return series, delivery


def test_links_at_read_each_held_link_and_its_round_trip_root() -> None:
    series, delivery = _episode()
    links = links_at(series, delivery, 3)
    assert links[("a", "d")] == pytest.approx((0.63, math.sqrt(0.88 * 0.5)))
    assert links[("a", "b")] == pytest.approx((0.65, 0.95))
    assert links[("b", "d")] == pytest.approx((0.9, 1.0))
    # A second the router held no row for is no link.
    assert ("b", "d") not in links_at(series, delivery, 2)


def test_metric_picks_rank_each_rows_candidates_under_each_metric() -> None:
    series, delivery = _episode()
    route = Route(
        t_s=3, node="a", dest="d", neighbors=("b", "d"), tq=(0.65, 0.63), router="b"
    )
    rows = choices([route], series, delivery, horizon_s=2, history_s=1)
    assert len(rows) == 1
    got = metric_picks(rows, series, delivery)
    assert list(got) == list(METRICS)
    assert got[CLAMP].tolist() == [0]  # b
    assert got[PRODUCT].tolist() == [1]  # d


def test_metric_picks_never_take_a_candidate_with_no_path_onward() -> None:
    """At second 2 `b` holds no link to `d`, so every metric must go
    direct, however weak the direct link reads."""
    series, delivery = _episode()
    route = Route(
        t_s=2, node="a", dest="d", neighbors=("b", "d"), tq=(0.65, 0.63), router="b"
    )
    # `choices` needs every candidate's own link row, which a and b both
    # have at second 2; only b's onward link is missing.
    rows = choices([route], series, delivery, horizon_s=2, history_s=1)
    got = metric_picks(rows, series, delivery)
    for name in METRICS:
        assert got[name].tolist() == [1], name


def test_model_gap_is_the_models_value_less_the_routers_split_by_direct() -> None:
    """Signed, `/ 255`: the model's value for each candidate minus
    the TQ the router held for it. At second 3 the model values the relay
    `b` at min(0.9 - HOP, 0.65) = 0.65 and the direct link at 0.63; the
    router held 0.60 and 0.65."""
    series, delivery = _episode()
    route = Route(
        t_s=3, node="a", dest="d", neighbors=("b", "d"), tq=(0.60, 0.65), router="d"
    )
    rows = choices([route], series, delivery, horizon_s=2, history_s=1)
    direct, relay = model_gap(rows, series, delivery)
    assert direct.tolist() == pytest.approx([(0.63 - 0.65) * 255])
    assert relay.tolist() == pytest.approx([(0.65 - 0.60) * 255])


def test_model_gap_leaves_out_a_candidate_the_model_has_no_path_through() -> None:
    series, delivery = _episode()
    route = Route(
        t_s=2, node="a", dest="d", neighbors=("b", "d"), tq=(0.60, 0.65), router="d"
    )
    rows = choices([route], series, delivery, horizon_s=2, history_s=1)
    direct, relay = model_gap(rows, series, delivery)
    assert len(direct) == 1
    assert len(relay) == 0


def test_model_gap_lets_a_relay_advertise_its_echo_scaled_value() -> None:
    """A node advertises the TQ it ranks by, so what `a` holds through `b` is
    already scaled by `b`'s echo ratio to `d`, but not by `a`'s own to `b`.
    With `b`-`d` delivering half each way, `b` offers 0.9 x 0.5 = 0.45."""
    series, delivery = _episode()
    for edge in (("b", "d"), ("d", "b")):
        delivery[edge] = np.full(N, 0.5)
    route = Route(
        t_s=3, node="a", dest="d", neighbors=("b", "d"), tq=(0.40, 0.63), router="d"
    )
    rows = choices([route], series, delivery, horizon_s=2, history_s=1)
    _, relay = model_gap(rows, series, delivery)
    assert relay.tolist() == pytest.approx([(0.45 - HOP - 0.40) * 255])


def test_own_tq_picks_scale_the_routers_tqs_by_an_echo_ratio_new_or_old() -> None:
    """The relay's link dies at second 30. Its raw TQ still reads higher. An
    echo ratio of that second, perfect or counted, drops it at once; one
    averaged over the last 24 s, counted or not, still holds the seconds it
    delivered, and keeps it."""
    t = 32
    n = t + 10
    relay = np.where(np.arange(n) < 30, 1.0, 0.0)
    delivery = {
        ("a", "b"): relay,
        ("b", "a"): relay,
        ("a", "d"): np.full(n, 0.5),
        ("d", "a"): np.full(n, 0.5),
        ("b", "d"): np.full(n, 1.0),
        ("d", "b"): np.full(n, 1.0),
    }
    series = [
        LinkSeries(
            node=a,
            neighbor=b,
            quality=np.full(n, 0.9),
            tq=np.full(n, 0.9),
            frames=np.arange(n, dtype=float),
            delivery=delivery[(a, b)],
        )
        for a, b in (("a", "b"), ("a", "d"))
    ]
    route = Route(
        t_s=t, node="a", dest="d", neighbors=("b", "d"), tq=(0.9, 0.8), router="b"
    )
    rows = choices([route], series, delivery, horizon_s=2, history_s=1)
    got = own_tq_picks(rows, delivery, np.random.default_rng(0))
    assert ECHO_WINDOW_S == 24
    assert {k: v.tolist() for k, v in got.items()} == {
        OWN_TQ: [0],
        OWN_TQ_NOW: [1],
        OWN_TQ_COUNTED: [1],
        OWN_TQ_AGED: [0],
        OWN_TQ_WINDOW: [0],
    }


def test_own_tq_picks_on_links_that_hold_still_differ_only_by_counting() -> None:
    """With constant links the age of the ratio costs nothing: only the two
    counted ones ever leave the better link, whose lead 16 counts cannot
    resolve."""
    n = 60
    delivery = {
        edge: np.full(n, p)
        for (a, b), p in {("a", "b"): 0.8, ("a", "d"): 0.75, ("b", "d"): 1.0}.items()
        for edge in ((a, b), (b, a))
    }
    series = [
        LinkSeries(
            node="a",
            neighbor=b,
            quality=np.full(n, 0.9),
            tq=np.full(n, 0.9),
            frames=np.arange(n, dtype=float),
            delivery=delivery[("a", b)],
        )
        for b in ("b", "d")
    ]
    routes = [
        Route(
            t_s=t, node="a", dest="d", neighbors=("b", "d"), tq=(0.9, 0.9), router="b"
        )
        for t in range(1, 50)
    ]
    rows = choices(routes, series, delivery, horizon_s=2, history_s=1)
    got = own_tq_picks(rows, delivery, np.random.default_rng(0))
    assert not got[OWN_TQ_NOW].any()
    assert not got[OWN_TQ_AGED].any()
    assert got[OWN_TQ_COUNTED].any()
    assert got[OWN_TQ_WINDOW].any()


def test_module_has_no_simulator_dependency() -> None:
    """The pure half imports numpy and the ml package only, so it runs where
    the PyO3 extension does not."""
    source = path_metric.__loader__.get_source(path_metric.__name__)
    assert "wayfinder_sim" not in source
    assert "wayfinder_py" not in source
