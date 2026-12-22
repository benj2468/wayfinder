"""Counting what a link loses from the sequence numbers that arrive."""

from __future__ import annotations

import numpy as np
import pytest
from wayfinder_ml.features import (
    LinkObservation,
    OriginatorObservation,
    PathObservation,
    RouterSnapshot,
)
from wayfinder_ml.link_delivery import EVIDENCE, LinkEvidence


def _snapshot(seqno: int, via: str = "b") -> RouterSnapshot:
    """What `a` holds after hearing `b`'s OGM `seqno` through `via`."""
    path = PathObservation(via, 200, seqno, 0, 0)
    b = OriginatorObservation("b", 0, seqno, 200, via, (path,))
    link = LinkObservation("b", 0, 204, 10)
    return RouterSnapshot("a", 0, (b,), (link,), 1, (1, 8))


def _ratio(seqnos: list[int], via: str = "b") -> float:
    evidence = LinkEvidence()
    for seqno in seqnos:
        row = evidence.see([_snapshot(seqno, via)])["a", "b"]
    return float(row[EVIDENCE.index("heard_ratio")])


def test_a_neighbour_heard_every_time_reads_near_one() -> None:
    assert _ratio(list(range(1, 200))) > 0.95


@pytest.mark.parametrize("every", [2, 5])
def test_gaps_in_the_numbers_are_frames_lost(every: int) -> None:
    assert _ratio(list(range(1, 400, every))) == pytest.approx(1 / every, abs=0.05)


def test_looking_twice_at_one_ogm_counts_it_once() -> None:
    once = list(range(1, 50, 2))
    assert _ratio([s for s in once for _ in range(4)]) == _ratio(once)


def test_an_ogm_relayed_by_another_says_nothing_about_the_link() -> None:
    assert _ratio(list(range(1, 50)), via="c") == 0.5


def test_a_new_link_has_a_row_before_anything_is_counted() -> None:
    row = LinkEvidence().see([_snapshot(7)])["a", "b"]
    assert row.shape == (len(EVIDENCE),)
    assert row[EVIDENCE.index("quality")] == pytest.approx(0.8)
    assert row[EVIDENCE.index("sent")] == 0.0


def test_the_estimator_learns_what_a_link_delivers() -> None:
    pytest.importorskip("torch")
    from wayfinder_ml.train.links import fit_links

    rng = np.random.default_rng(0)
    evidence = rng.random((4000, len(EVIDENCE)), dtype=np.float32)
    delivery = evidence[:, EVIDENCE.index("heard_ratio")]
    model = fit_links(evidence, delivery, epochs=20, batch_size=64)
    assert np.abs(model.delivery(evidence) - delivery).mean() < 0.03


def test_fitting_needs_a_label_per_row() -> None:
    pytest.importorskip("torch")
    from wayfinder_ml.train.links import fit_links

    with pytest.raises(ValueError, match="labels"):
        fit_links(np.zeros((3, len(EVIDENCE)), np.float32), np.zeros(2, np.float32))
