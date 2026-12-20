"""Scoring a policy on the rows an attack changed the answer for.

numpy only, like `stats`: these run without torch or the simulator.
"""

from __future__ import annotations

import numpy as np
import pytest
from wayfinder_ml import attack, schema
from wayfinder_ml.schema import CANDIDATE_FEATURES, MAX_PATHS, NO_LABEL

_TQ = CANDIDATE_FEATURES.index("tq")
_LINK = CANDIDATE_FEATURES.index("link_quality")


def _batch(labels: list[int], tq: list[list[float]]) -> schema.FeatureBatch:
    """Two-candidate rows with the given TQs and oracle labels."""
    n = len(labels)
    candidates = np.zeros((n, MAX_PATHS, len(CANDIDATE_FEATURES)), np.float32)
    candidates[:, :2, _TQ] = np.asarray(tq, np.float32)
    candidates[:, :2, _LINK] = 0.5
    mask = np.zeros((n, MAX_PATHS), bool)
    mask[:, :2] = True
    return schema.FeatureBatch(
        candidates=candidates,
        mask=mask,
        context=np.zeros((n, len(schema.CONTEXT_FEATURES)), np.float32),
        label=np.asarray(labels, np.int8),
        cost=np.where(mask, 1.0, np.inf).astype(np.float32),
    )


def test_affected_rows_are_labelled_rows_whose_answer_the_attack_moved() -> None:
    batch = _batch([0, 1, NO_LABEL, 1], [[0.9, 0.5]] * 4)
    honest = np.asarray([0, 0, 0, NO_LABEL], np.int8)

    # row 0: unchanged. row 1: moved. row 2: the attack left no candidate
    # worth labelling. row 3: the honest oracle's hop was not a candidate, so
    # there is no poisoned slot to be misled into.
    assert attack.affected(batch, honest).tolist() == [False, True, False, False]


def test_affected_refuses_a_label_array_of_the_wrong_length() -> None:
    with pytest.raises(ValueError, match="honest_label"):
        attack.affected(_batch([0], [[0.9, 0.5]]), np.zeros(2, np.int8))


def test_score_counts_agreement_and_misled_picks() -> None:
    batch = _batch([1, 1, 0, NO_LABEL], [[0.9, 0.5]] * 4)
    honest = np.asarray([0, 0, 0, 0], np.int8)
    choice = np.asarray([0, 1, 0, 0], np.int8)

    every = attack.score(choice, batch, honest, np.ones(4, bool))
    assert (every.rows, every.agreements) == (3, 2)
    # Only rows 0 and 1 are affected; row 0 took the poisoned slot.
    assert (every.affected, every.misled) == (2, 1)
    assert every.agreement == pytest.approx(2 / 3)
    assert every.misled_share == pytest.approx(1 / 2)

    only_last = attack.score(choice, batch, honest, np.asarray([0, 0, 1, 1], bool))
    assert (only_last.rows, only_last.affected, only_last.misled) == (1, 0, 0)
    assert only_last.misled_share == 0.0


def test_feature_gap_is_poisoned_slot_minus_oracle_slot_on_affected_rows() -> None:
    batch = _batch([1, 1, 0], [[0.9, 0.5], [0.7, 0.6], [0.1, 0.9]])
    honest = np.asarray([0, 0, 0], np.int8)

    gap = attack.feature_gap(batch, honest, np.ones(3, bool))

    # rows 0 and 1 are affected: poisoned slot 0, oracle slot 1.
    assert gap["tq"] == pytest.approx(((0.9 - 0.5) + (0.7 - 0.6)) / 2)
    assert gap["link_quality"] == pytest.approx(0.0)
    assert set(gap) == set(CANDIDATE_FEATURES)


def test_tq_favours_poisoned_counts_ties_as_favouring_it() -> None:
    batch = _batch([1, 1, 1], [[0.9, 0.5], [0.6, 0.6], [0.2, 0.8]])
    honest = np.asarray([0, 0, 0], np.int8)

    assert attack.tq_favours_poisoned(batch, honest, np.ones(3, bool)) == pytest.approx(
        2 / 3
    )


def test_feature_gap_is_empty_with_no_affected_rows() -> None:
    batch = _batch([0], [[0.9, 0.5]])
    honest = np.zeros(1, np.int8)

    assert attack.feature_gap(batch, honest, np.ones(1, bool)) == {}
    assert attack.tq_favours_poisoned(batch, honest, np.ones(1, bool)) == 0.0
