"""Does a link forecast change the next hop (wf-u1k6)? The half that drives a
real simulation.

Skipped where SimPy or the PyO3 extension are absent, like
`test_link_trend_baseline.py`.
"""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")
pytest.importorskip("wayfinder_py")

from wayfinder_ml import hop_choice, hop_choice_baseline, link_trend, path_metric
from wayfinder_sim.randomise import FieldRanges, draw_field

_SMALL = FieldRanges(nodes=(5, 5), side_m=(600.0, 600.0), mobile_fraction=(1.0, 1.0))


def test_run_records_each_routers_candidates_and_its_own_pick() -> None:
    field = draw_field(0, _SMALL)
    episode = hop_choice_baseline.run(field, duration_s=20)

    assert episode.series, "five radios 600 m apart should hear each other"
    assert episode.routes, "and some of them should route through others"
    for r in episode.routes:
        assert r.node != r.dest
        assert r.router in r.neighbors
        assert list(r.neighbors) == sorted(set(r.neighbors))
        assert len(r.tq) == len(r.neighbors)
        assert all(0.0 <= q <= 1.0 for q in r.tq)
        assert 1 <= r.t_s <= 20
    # Every directed pair carries its noiseless delivery for every second.
    for a in field.names:
        for b in field.names:
            if a != b:
                assert episode.delivery[(a, b)][7] == pytest.approx(
                    field.delivery_at(a, b, 7)
                )


def test_run_is_deterministic_for_a_seed() -> None:
    a = hop_choice_baseline.run(draw_field(1, _SMALL), duration_s=12)
    b = hop_choice_baseline.run(draw_field(1, _SMALL), duration_s=12)
    assert a.routes == b.routes


def test_report_prints_one_line_per_policy_and_horizon() -> None:
    episode = hop_choice_baseline.run(draw_field(0, _SMALL), duration_s=40)
    text = hop_choice_baseline.report(
        episode.series, [episode], horizons_s=(2, 5), history_s=3
    )
    policies = (
        hop_choice.ROUTER,
        hop_choice.PRESENT_TRUTH,
        *hop_choice_baseline.POLICIES,
    )
    for h in (2, 5):
        for name in policies:
            assert f"| {h} | {name} |" in text
    # The router's misses now, split by whether it bypassed the destination.
    assert "| bypassed |" in text
    # The same rows ranked under each path metric (wf-13uq).
    for name in path_metric.METRICS:
        assert f"| {name} |" in text
    # How far the settled model's TQ sits from the router's, by candidate.
    assert "| direct |" in text
    assert "| relay |" in text
    # The router's misses split by kind and age (wf-4n88).
    for kind in hop_choice.MISS_KINDS:
        assert f"| {kind} |" in text
    assert "| all misses |" in text
    for name in hop_choice_baseline.POLICIES:
        assert name in (*link_trend.FORECASTERS, *link_trend.GEOMETRY_FORECASTERS)


def test_report_scores_in_minus_log_delivery_unless_asked_for_etx() -> None:
    """wf-8vpj: the mesh does not re-send a lost frame per hop, so regret is
    `-ln p` by default. ETX stays available to reproduce older tables."""
    episode = hop_choice_baseline.run(draw_field(0, _SMALL), duration_s=40)
    default = hop_choice_baseline.report(
        episode.series, [episode], horizons_s=(2,), history_s=3
    )
    etx = hop_choice_baseline.report(
        episode.series, [episode], horizons_s=(2,), history_s=3, cost="etx"
    )
    assert "| regret -ln p |" in default
    assert "regret now -ln p" in default
    assert "ETX" not in default
    assert "| regret ETX |" in etx
    assert "regret now ETX" in etx


def test_main_refuses_an_unknown_cost() -> None:
    with pytest.raises(SystemExit):
        hop_choice_baseline.main(["--cost", "hops"])


def test_main_refuses_train_and_test_seeds_that_overlap() -> None:
    with pytest.raises(SystemExit):
        hop_choice_baseline.main(["--train-seeds", "0:2", "--test-seeds", "1:3"])
