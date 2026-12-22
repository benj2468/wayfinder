"""What a data-only insider shows the routers once there is traffic for it to
withhold, measured over seeds against its honest twin and a placebo twin
(`insider_signal`, wf-ef7w)."""

from __future__ import annotations

import math

import numpy as np
import pytest
from wayfinder_ml.features import (
    LinkObservation,
    OriginatorObservation,
    PathObservation,
    RouterSnapshot,
    _candidate_row,
)
from wayfinder_ml.insider_signal import (
    STATS,
    SignalEpisode,
    insider_view,
    report,
    shift,
)


def _path(neighbor: str, tq: int) -> PathObservation:
    return PathObservation(
        neighbor=neighbor,
        last_tq=tq,
        last_seqno=10,
        last_heard_ms=900,
        interval_estimate_ms=1000,
    )


def _originator(name: str, best: str | None, *paths) -> OriginatorObservation:
    return OriginatorObservation(
        originator=name,
        last_heard_ms=900,
        last_seqno=10,
        max_tq=max(p.last_tq for p in paths),
        best_next_hop=best,
        paths=tuple(paths),
    )


def _snapshot(node: str, *originators, links=()) -> RouterSnapshot:
    return RouterSnapshot(
        node=node,
        now_ms=1000,
        originators=tuple(originators),
        links=tuple(links),
        neighbor_count=len(links),
        originator_occupancy=(len(originators), 32),
    )


X = "x"  # the insider


def test_the_view_reads_only_slots_whose_next_hop_is_an_insider() -> None:
    link = LinkObservation(neighbor=X, iface_idx=0, ewma_quality=200, sample_count=40)
    via_x = _path(X, 180)
    a = _snapshot(
        "a",
        _originator("d", X, via_x, _path("b", 250)),  # offers x, selects it
        _originator("e", "b", _path("b", 240)),  # offers no slot through x
        links=(link,),
    )
    view = insider_view([a], frozenset({X}))

    assert (view.rows, view.offering, view.selecting, view.slots) == (2, 1, 1, 1)
    expected = _candidate_row(via_x, a.originators[0], link, a.now_ms)
    assert np.allclose(view.means()[: len(expected)], expected)
    means = dict(zip(STATS, view.means()))
    assert means["offered"] == pytest.approx(0.5)
    assert means["selected"] == pytest.approx(1.0)


def test_the_insider_own_rows_and_rows_towards_it_are_left_out() -> None:
    # The insider's own table is not an honest router's view of it, and a
    # route *to* the insider has to end there whatever it withholds.
    own = _snapshot(X, _originator("d", "b", _path("b", 200)))
    towards = _snapshot("a", _originator(X, X, _path(X, 200)))
    view = insider_view([own, towards], frozenset({X}))
    assert view.rows == 0
    assert all(math.isnan(m) for m in view.means())


def test_a_router_that_offers_the_insider_but_routes_elsewhere_does_not_select_it() -> (
    None
):
    a = _snapshot("a", _originator("d", "b", _path(X, 250), _path("b", 200)))
    means = dict(zip(STATS, insider_view([a], frozenset({X})).means()))
    assert (means["offered"], means["selected"]) == (1.0, 0.0)
    # No link record to x: its link features read 0, as `build_batch` does.
    assert means["link_quality"] == 0.0


def test_views_add_up_over_instants() -> None:
    a = _snapshot("a", _originator("d", X, _path(X, 255)))
    b = _snapshot("b", _originator("d", "c", _path("c", 255)))
    one = insider_view([a], frozenset({X})) + insider_view([b], frozenset({X}))
    both = insider_view([a, b], frozenset({X}))
    assert np.allclose(one.means(), both.means(), equal_nan=True)


def test_a_shift_is_a_one_sample_t_over_episodes_skipping_the_undefined() -> None:
    s = shift(np.array([1.0, 2.0, 3.0, np.nan]))
    assert s.n == 3
    assert s.mean == pytest.approx(2.0)
    assert s.sd == pytest.approx(1.0)
    assert s.t == pytest.approx(2.0 / (1.0 / math.sqrt(3)))


@pytest.mark.parametrize("values", [[], [0.5], [0.2, 0.2]])
def test_a_shift_with_no_spread_to_measure_has_no_t(values) -> None:
    assert math.isnan(shift(np.asarray(values, float)).t)


def _episode(seed: int, behaviour: str, attacked: float, placebo: float):
    twin = np.zeros(len(STATS))
    return SignalEpisode(
        seed=seed,
        behaviour=behaviour,
        attacked=twin + attacked,
        twin=twin,
        placebo=twin + placebo,
        insider_drops=1,
    )


def test_the_report_sets_each_behaviour_shift_beside_its_placebo() -> None:
    episodes = [
        _episode(1, "grayhole", -0.2, 0.01),
        _episode(2, "grayhole", -0.4, -0.01),
        _episode(3, "blackhole", -1.0, 0.0),
    ]
    lines = {(line["behaviour"], line["stat"]): line for line in report(episodes)}

    tq = lines[("grayhole", "tq")]
    assert tq["episodes"] == 2
    assert tq["attack"].mean == pytest.approx(-0.3)
    assert tq["placebo"].mean == pytest.approx(0.0)
    assert lines[("all", "tq")]["episodes"] == 3
    assert {stat for _, stat in lines} == set(STATS)


def test_an_insider_that_withholds_nothing_leaves_its_twin_exactly_but_the_placebo_drifts() -> (
    None
):
    """Seed 105's central grayhole is routed around, so it drops nothing: the
    attacked run is its twin, and only the re-rolled dice move the placebo."""
    pytest.importorskip("simpy")
    from wayfinder_ml.insider_signal import run_episode
    from wayfinder_sim.randomise import AttackRanges, TrafficRanges, draw_field

    field = draw_field(
        105,
        attack=AttackRanges(onset_s=(20.0, 20.0), placement="central"),
        traffic=TrafficRanges(),
    )
    episode = run_episode(field, end_s=30.0, interval_s=1.0)

    assert episode.insider_drops == 0
    assert np.array_equal(episode.attacked, episode.twin, equal_nan=True)
    assert not np.allclose(episode.placebo, episode.twin, equal_nan=True)
