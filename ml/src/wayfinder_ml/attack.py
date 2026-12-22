"""Scoring a selection policy on the rows an attack changed the answer for.

On an attacked field the oracle labels against the channel *and* what each
captured insider withholds (`generate.labelling_graph`). A row whose label
differs from the one a channel-only oracle gives (`generate.AttackedRows`) is
a row where the attack moved the right answer, and the honest label names the
slot it poisoned: still the best path over the air, but through a relay that
drops the data. Those are the rows a policy must catch the insider on, and
pooled agreement hides them among the many rows no attack touches.

numpy only, like `stats`: a dataset is judged wherever it was copied to.
"""

from __future__ import annotations

import dataclasses

import numpy as np

from .schema import CANDIDATE_FEATURES, NO_LABEL, FeatureBatch

_TQ_COLUMN = CANDIDATE_FEATURES.index("tq")


def affected(batch: FeatureBatch, honest_label: np.ndarray) -> np.ndarray:
    """Rows where the attack moved the label: both labels exist and differ.

    A row the attacked oracle cannot label has no right answer to score. A row
    whose honest-field hop was not a candidate has no poisoned slot to be
    misled into, so it is not counted as affected either.
    """
    if honest_label.shape != (batch.rows,):
        raise ValueError(
            f"honest_label shape {honest_label.shape} != ({batch.rows},) rows"
        )
    return (
        (batch.label != NO_LABEL)
        & (honest_label != NO_LABEL)
        & (batch.label != honest_label)
    )


@dataclasses.dataclass(frozen=True)
class PolicyScore:
    """How one policy did over a group of rows."""

    rows: int
    """Labelled rows in the group."""
    agreements: int
    """Of `rows`, how many the policy picked the oracle's slot on."""
    affected: int
    """Of `rows`, how many the attack moved the label on."""
    misled: int
    """Of `affected`, how many the policy picked the poisoned slot on: it
    routed into the insider the oracle avoids."""

    @property
    def agreement(self) -> float:
        """Share of `rows` the policy got right, in `[0, 1]`."""
        return self.agreements / self.rows if self.rows else 0.0

    @property
    def misled_share(self) -> float:
        """Share of `affected` rows routed into the insider, in `[0, 1]`."""
        return self.misled / self.affected if self.affected else 0.0


def score(
    choice: np.ndarray,
    batch: FeatureBatch,
    honest_label: np.ndarray,
    where: np.ndarray,
) -> PolicyScore:
    """Score the slots `choice` picks over the rows `where` selects."""
    moved = affected(batch, honest_label) & where
    labelled = (batch.label != NO_LABEL) & where
    return PolicyScore(
        rows=int(labelled.sum()),
        agreements=int((labelled & (choice == batch.label)).sum()),
        affected=int(moved.sum()),
        misled=int((moved & (choice == honest_label)).sum()),
    )


def feature_gap(
    batch: FeatureBatch, honest_label: np.ndarray, where: np.ndarray
) -> dict[str, float]:
    """Per candidate feature, the mean of the poisoned slot's value minus the
    oracle slot's, over the affected rows in `where`.

    This is the "why" behind a misled policy: a feature whose gap is near zero
    or favours the poisoned slot carries nothing that tells the insider apart.
    Empty when no row is affected.
    """
    rows = np.flatnonzero(affected(batch, honest_label) & where)
    if rows.size == 0:
        return {}
    poisoned = batch.candidates[rows, honest_label[rows]]
    oracle = batch.candidates[rows, batch.label[rows]]
    gap = (poisoned - oracle).mean(axis=0)
    return {name: float(gap[i]) for i, name in enumerate(CANDIDATE_FEATURES)}


def tq_favours_poisoned(
    batch: FeatureBatch, honest_label: np.ndarray, where: np.ndarray
) -> float:
    """Share of the affected rows in `where` on which the poisoned slot's TQ is
    at least the oracle slot's, in `[0, 1]`: the rows `argmax(tq)` cannot get
    right except by a tie-break. `0.0` when no row is affected."""
    rows = np.flatnonzero(affected(batch, honest_label) & where)
    if rows.size == 0:
        return 0.0
    poisoned = batch.candidates[rows, honest_label[rows], _TQ_COLUMN]
    oracle = batch.candidates[rows, batch.label[rows], _TQ_COLUMN]
    return float((poisoned >= oracle).mean())
