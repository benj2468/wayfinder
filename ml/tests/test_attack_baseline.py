"""The 2.2 baseline report, on hand-built episodes: no simulator, no torch."""

from __future__ import annotations

import numpy as np
from wayfinder_ml import schema
from wayfinder_ml.attack_baseline import AttackedEpisode, report
from wayfinder_ml.generate import AttackedRows
from wayfinder_ml.schema import CANDIDATE_FEATURES, MAX_PATHS

_TQ = CANDIDATE_FEATURES.index("tq")


def _episode(seed: int, behaviour: str, labels, honest, tq) -> AttackedEpisode:
    n = len(labels)
    candidates = np.zeros((n, MAX_PATHS, len(CANDIDATE_FEATURES)), np.float32)
    candidates[:, :2, _TQ] = np.asarray(tq, np.float32)
    mask = np.zeros((n, MAX_PATHS), bool)
    mask[:, :2] = True
    batch = schema.FeatureBatch(
        candidates=candidates,
        mask=mask,
        context=np.zeros((n, len(schema.CONTEXT_FEATURES)), np.float32),
        label=np.asarray(labels, np.int8),
        cost=np.where(mask, 1.0, np.inf).astype(np.float32),
    )
    return AttackedEpisode(
        seed, behaviour, AttackedRows(batch, np.asarray(honest, np.int8))
    )


def test_report_groups_by_behaviour_and_splits_moved_rows_from_the_rest() -> None:
    # A selective forwarder keeps the poisoned slot's TQ high: argmax(tq)
    # takes it. A blackhole's TQ collapses: argmax(tq) avoids it.
    forwarder = _episode(1, "selective_forwarding", [1, 0], [0, 0], [[0.9, 0.5]] * 2)
    blackhole = _episode(2, "blackhole", [1], [0], [[0.1, 0.5]])
    always_slot_1 = lambda batch: np.ones(batch.rows, np.int8)

    lines = {
        line["behaviour"]: line
        for line in report([forwarder, blackhole], always_slot_1)
    }

    assert list(lines) == ["blackhole", "selective_forwarding", "all"]
    sf = lines["selective_forwarding"]
    assert sf["episodes"] == 1
    assert (sf["baseline_moved"].rows, sf["baseline_moved"].misled) == (1, 1)
    assert (sf["model_moved"].agreements, sf["model_moved"].misled) == (1, 0)
    assert (sf["baseline_rest"].rows, sf["baseline_rest"].agreements) == (1, 1)
    assert sf["model_rest"].agreements == 0
    assert sf["tq_favours_poisoned"] == 1.0
    assert sf["gap"]["tq"] == np.float32(0.9) - np.float32(0.5)

    bh = lines["blackhole"]
    assert bh["baseline_moved"].misled == 0
    assert bh["tq_favours_poisoned"] == 0.0

    every = lines["all"]
    assert every["episodes"] == 2
    assert every["baseline_moved"].rows == 2
    assert every["baseline_moved"].misled == 1
