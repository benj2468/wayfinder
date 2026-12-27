"""The delivery-feature measurement, on hand-built rows: no simulator, no torch."""

from __future__ import annotations

import math

import numpy as np
from wayfinder_ml import delivery_baseline as db
from wayfinder_ml import schema
from wayfinder_ml.schema import CANDIDATE_FEATURES, MAX_PATHS, NO_LABEL

_TQ = CANDIDATE_FEATURES.index("tq")
_DELIVERY = CANDIDATE_FEATURES.index("delivery")
_JUDGED = CANDIDATE_FEATURES.index("delivery_judged")


def _batch(*rows) -> schema.FeatureBatch:
    """Each row is its slots, `(tq, delivery, frames judged, cost)` each."""
    n = len(rows)
    candidates = np.zeros((n, MAX_PATHS, len(CANDIDATE_FEATURES)), np.float32)
    mask = np.zeros((n, MAX_PATHS), bool)
    cost = np.full((n, MAX_PATHS), np.inf, np.float32)
    for r, slots in enumerate(rows):
        for s, (tq, delivery, judged, price) in enumerate(slots):
            candidates[r, s, _TQ] = tq
            candidates[r, s, _DELIVERY] = delivery
            candidates[r, s, _JUDGED] = math.log1p(judged) / schema.LOG_SCALE
            mask[r, s], cost[r, s] = True, price
    return schema.FeatureBatch(
        candidates=candidates,
        mask=mask,
        context=np.zeros((n, len(schema.CONTEXT_FEATURES)), np.float32),
        label=np.where(mask.any(axis=1), cost.argmin(axis=1), NO_LABEL).astype(np.int8),
        cost=cost,
    )


def test_only_rows_with_a_judged_path_carry_the_signal() -> None:
    batch = _batch(
        [(0.9, 1.0, 0, 0.1), (0.5, 1.0, 0, 0.2)],
        [(0.9, 1.0, 0, 0.1), (0.5, 0.8, 16, 0.2)],
        [],
    )
    assert db.judged_rows(batch).tolist() == [False, True, False]


def test_blanking_removes_the_delivery_columns_and_nothing_else() -> None:
    batch = _batch([(0.9, 0.1, 40, 0.1), (0.5, 0.8, 16, 0.2)])
    blank = db.without_delivery(batch)
    assert not db.judged_rows(blank).any()
    assert blank.candidates[0, :2, _DELIVERY].tolist() == [1.0, 1.0]
    np.testing.assert_array_equal(
        blank.candidates[..., _TQ], batch.candidates[..., _TQ]
    )
    assert db.judged_rows(batch).all(), "the input is left alone"


def test_the_rule_leaves_a_failing_hop_only_on_enough_evidence() -> None:
    batch = _batch(
        [(0.9, 0.1, 16, 2.0), (0.5, 1.0, 0, 0.1)],  # failing: leave it
        [(0.9, 0.1, 15, 2.0), (0.5, 1.0, 0, 0.1)],  # too few frames judged
        [(0.9, 0.6, 99, 2.0), (0.5, 1.0, 0, 0.1)],  # losing, but over half arrive
        [(0.9, 0.3, 99, 2.0), (0.2, 1.0, 0, 0.1)],  # still ahead once scaled
    )
    assert db.failing_rule(batch).tolist() == [1, 0, 0, 0]


def test_a_pick_is_worth_what_its_path_delivers() -> None:
    batch = _batch(
        [(0.9, 1.0, 9, math.log(2)), (0.5, 1.0, 0, 0.0)],
        [(0.9, 1.0, 9, math.inf), (0.5, 1.0, 0, 0.0)],
        [],
    )
    worth = db.delivered(np.array([0, 0, NO_LABEL], np.int8), batch)
    np.testing.assert_allclose(worth, [0.5, 0.0, 0.0], atol=1e-6)


def test_the_interval_pairs_episodes_and_weights_each_once() -> None:
    # Two episodes, one with 100 rows and one with 1: +0.1 and +0.3 average 0.2.
    mean, low, high = db.paired_gain(
        [np.full(100, 0.6), np.full(1, 0.8)], [np.full(100, 0.5), np.full(1, 0.5)]
    )
    assert math.isclose(mean, 0.2)
    assert math.isclose(low, 0.1) and math.isclose(high, 0.3)
