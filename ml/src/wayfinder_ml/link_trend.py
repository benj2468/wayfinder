"""Link-quality forecasting (wf-9): can a router's own history of a link say
where that link is heading?

wf-9's first application is predictive link metrics: de-prefer a link that is
degrading *before* it fails, instead of after its EWMA has fallen. That only
pays if a link's observed past predicts its future better than its observed
present does. This module measures that, and nothing else: it is the
baseline the epic needs before anyone builds a model or asks the router to
keep a history.

Rows are per directed link `(node, neighbor)` per whole second. The features
are what the node holds for that neighbor at t, plus how each changed over
the previous `history_s` seconds (`FEATURES`). Keeping that history is the one
thing a node does not do today: a forecaster that turns out to need it would
need the router to store it, which is a design doc, not this module. The label
is the share of frames the link delivers at `t + horizon_s`, averaged over
the per-frame noise (`FieldDraw.average_delivery`), because that is the
quantity a route choice is betting on.

Forecasters are binned conditional means (`BinnedForecaster`), not a trained
network. They are nonparametric, numpy-only and fitted in one pass, so the
same code answers "is there signal in these columns at all?" without a choice
of architecture hiding the answer. A neural model would be a later step, and
only worth taking if these show headroom.

numpy only, like `stats`: it runs wherever the series were copied to.
`link_trend_baseline` is the half that drives the simulator.
"""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Mapping, Sequence

import numpy as np

ROUTER_FEATURES: tuple[str, ...] = (
    "quality",
    "quality_trend",
    "tq",
    "tq_trend",
    "frame_rate",
)
"""The columns a node could compute from its own router state, in order.

- `quality`: the link table's EWMA quality for this neighbor, `/ 255`.
- `quality_trend`: `quality(t) - quality(t - history_s)`.
- `tq`: the TQ of this neighbor's own originator record, on the path through
  itself (the one-hop TQ), `/ 255`; `0` when it has no such path.
- `tq_trend`: `tq(t) - tq(t - history_s)`.
- `frame_rate`: frames heard from this neighbor per second over the history
  (`LinkQualityRecord.sample_count`'s growth).
"""

GEOMETRY_FEATURES: tuple[str, ...] = ("distance", "loss_ahead_db")
"""Columns a node does not hold today: where its neighbour is and where it is
heading (wf-w4ct). NaN for a series without geometry.

- `distance`: metres to the neighbour at t.
- `loss_ahead_db`: the free-space path loss the pair's relative course adds
  by `t + horizon_s` if neither radio turns, `20·log10(d_ahead / d_now)`,
  each distance floored at 1 m as `FreeSpacePathLoss.path_loss_db` does.
  Negative for a neighbour closing in. It is horizon-dependent, which is the
  point: it is the one column that looks ahead.
"""

FEATURES: tuple[str, ...] = ROUTER_FEATURES + GEOMETRY_FEATURES
"""Every column `windows` emits: the router's, then geometry's."""

FORECASTERS: Mapping[str, tuple[tuple[str, ...], int]] = {
    "quality": (("quality",), 40),
    "quality + tq": (("quality", "tq"), 20),
    "quality + trend": (("quality", "quality_trend"), 20),
    "all five": (ROUTER_FEATURES, 6),
}
"""Each forecaster's columns and bins per column. `quality` reads only the
present and is the reactive baseline, the stand-in for what the router does
today. The others add history. Bins shrink as columns grow so that every
forecaster has a comparable number of rows per cell (40, 400 and 7776 cells)."""

GEOMETRY_FORECASTERS: Mapping[str, tuple[tuple[str, ...], int]] = {
    "quality + loss ahead": (("quality", "loss_ahead_db"), 20),
    "quality + distance + loss ahead": (("quality", "distance", "loss_ahead_db"), 12),
}
"""Forecasters that read geometry (wf-w4ct), scored only when every series
carries it. `loss ahead` says which way the link's signal is going; `distance`
adds where on the delivery waterfall it starts, which `quality` reads only
through the field's noise."""

MOVING = 0.1
"""How far a link's average delivery has to change over the horizon for its
row to count as moving (`score`)."""


@dataclasses.dataclass(frozen=True)
class LinkSeries:
    """One directed link over an episode, one entry per whole second from 0.

    The router-side arrays are NaN at a second the node's link table held no
    row for this neighbor. `delivery` is ground truth and always present.
    """

    node: str
    """The node whose router state this is."""
    neighbor: str
    """The neighbor the row describes."""
    quality: np.ndarray
    """EWMA quality `/ 255`."""
    tq: np.ndarray
    """One-hop TQ `/ 255`, `0` where the node held no path through the
    neighbor itself."""
    frames: np.ndarray
    """Cumulative frames heard from the neighbor (`sample_count`)."""
    delivery: np.ndarray
    """The share of frames the link delivers, averaged over the noise."""
    offset: np.ndarray | None = None
    """`[n, 3]`: the neighbor's position minus the node's, in metres, as the
    two radios' GNSS would report it. `None` for a series without geometry."""
    velocity: np.ndarray | None = None
    """`[n, 3]`: the neighbor's velocity minus the node's, in m/s, as GNSS
    would report it. Present exactly when `offset` is."""

    @property
    def has_geometry(self) -> bool:
        """Whether the series carries `offset` and `velocity`."""
        return self.offset is not None and self.velocity is not None


@dataclasses.dataclass(frozen=True)
class Windows:
    """Rows cut from one or more series (`windows`, `concat`)."""

    features: np.ndarray
    """`[rows, len(FEATURES)]`."""
    target: np.ndarray
    """Average delivery at `t + horizon_s`."""
    present: np.ndarray
    """Average delivery at `t`: what a perfect estimate of the present
    would forecast."""
    t_s: np.ndarray
    """The second each row was read at."""


def _empty() -> Windows:
    return Windows(
        features=np.zeros((0, len(FEATURES))),
        target=np.zeros(0),
        present=np.zeros(0),
        t_s=np.zeros(0, dtype=int),
    )


def windows(
    series: LinkSeries, *, horizon_s: int, history_s: int, warmup_s: int = 0
) -> Windows:
    """One row per second `t` at which the router held the link both at `t`
    and at `t - history_s`, and `t + horizon_s` is still inside the series.
    No row is read before `warmup_s`, while the mesh is still converging.

    A second the router held no row for yields no row, rather than an
    imputed one: a forecaster must not learn from a quality the router never
    reported.
    """
    if horizon_s <= 0 or history_s <= 0:
        raise ValueError(
            f"horizon_s ({horizon_s}) and history_s ({history_s}) must be positive"
        )
    n = len(series.delivery)
    t = np.arange(max(history_s, warmup_s), n - horizon_s)
    if len(t) == 0:
        return _empty()
    past = t - history_s
    held = ~np.isnan(series.quality[t]) & ~np.isnan(series.quality[past])
    t, past = t[held], past[held]
    if len(t) == 0:
        return _empty()

    if series.has_geometry:
        offset = series.offset[t]
        now = np.maximum(np.linalg.norm(offset, axis=1), 1.0)
        ahead = np.maximum(
            np.linalg.norm(offset + series.velocity[t] * horizon_s, axis=1), 1.0
        )
        distance = np.linalg.norm(offset, axis=1)
        loss_ahead = 20 * np.log10(ahead / now)
    else:
        distance = loss_ahead = np.full(len(t), math.nan)

    features = np.column_stack(
        [
            series.quality[t],
            series.quality[t] - series.quality[past],
            series.tq[t],
            series.tq[t] - series.tq[past],
            (series.frames[t] - series.frames[past]) / history_s,
            distance,
            loss_ahead,
        ]
    )
    return Windows(
        features=features,
        target=series.delivery[t + horizon_s],
        present=series.delivery[t],
        t_s=t,
    )


def concat(parts: Sequence[Windows]) -> Windows:
    """`parts` joined in order."""
    if not parts:
        return _empty()
    return Windows(
        features=np.concatenate([p.features for p in parts]),
        target=np.concatenate([p.target for p in parts]),
        present=np.concatenate([p.present for p in parts]),
        t_s=np.concatenate([p.t_s for p in parts]),
    )


@dataclasses.dataclass(frozen=True)
class BinnedForecaster:
    """The training rows' mean target in each cell of a grid over some
    feature columns, with each column cut at its training quantiles."""

    columns: tuple[int, ...]
    edges: tuple[np.ndarray, ...]
    bins: int
    means: np.ndarray
    """Per-cell mean target; the training mean for a cell no row fell in."""

    @classmethod
    def fit(
        cls,
        features: np.ndarray,
        target: np.ndarray,
        *,
        columns: Sequence[str],
        bins: int,
    ) -> BinnedForecaster:
        """Fit on `features`/`target`, gridding the named `FEATURES` columns
        into `bins` quantile bins each."""
        unknown = [c for c in columns if c not in FEATURES]
        if unknown:
            raise ValueError(f"unknown feature column(s) {unknown}; have {FEATURES}")
        idx = tuple(FEATURES.index(c) for c in columns)
        quantiles = np.linspace(0.0, 1.0, bins + 1)[1:-1]
        edges = tuple(np.quantile(features[:, i], quantiles) for i in idx)
        cells = bins ** len(idx)
        key = cls._key(features, idx, edges, bins)
        total = np.bincount(key, weights=target, minlength=cells)
        count = np.bincount(key, minlength=cells)
        fallback = float(target.mean()) if len(target) else 0.0
        means = np.where(count > 0, total / np.maximum(count, 1), fallback)
        return cls(columns=idx, edges=edges, bins=bins, means=means)

    @staticmethod
    def _key(
        features: np.ndarray,
        columns: tuple[int, ...],
        edges: tuple[np.ndarray, ...],
        bins: int,
    ) -> np.ndarray:
        digits = tuple(np.digitize(features[:, c], e) for c, e in zip(columns, edges))
        return np.ravel_multi_index(digits, (bins,) * len(columns))

    def predict(self, features: np.ndarray) -> np.ndarray:
        """The forecast delivery for each row, in `[0, 1]`."""
        key = self._key(features, self.columns, self.edges, self.bins)
        return np.clip(self.means[key], 0.0, 1.0)


@dataclasses.dataclass(frozen=True)
class Score:
    """How far a forecast landed from the horizon's delivery (`score`)."""

    rows: int
    moving_rows: int
    """Rows whose delivery changed by at least `moving` over the horizon."""
    mae: float
    mae_moving: float
    """NaN when no row moved."""
    mae_still: float
    """NaN when every row moved."""


def _mean(x: np.ndarray) -> float:
    return float(x.mean()) if len(x) else math.nan


def score(
    predicted: np.ndarray,
    target: np.ndarray,
    present: np.ndarray,
    *,
    moving: float = MOVING,
) -> Score:
    """Mean absolute error, overall and split by whether the link moved.

    The split is the point. A forecaster that reads history earns its place
    on links that changed; on still links, the best it can do is to estimate
    the present well.
    """
    error = np.abs(predicted - target)
    moved = np.abs(target - present) >= moving
    return Score(
        rows=len(target),
        moving_rows=int(moved.sum()),
        mae=_mean(error),
        mae_moving=_mean(error[moved]),
        mae_still=_mean(error[~moved]),
    )


def evaluate(
    train: Sequence[LinkSeries],
    test: Sequence[LinkSeries],
    *,
    horizon_s: int,
    history_s: int,
    warmup_s: int = 0,
    moving: float = MOVING,
) -> dict[str, Score]:
    """Fit each of `FORECASTERS` on `train`'s rows and score it on `test`'s,
    next to `"present truth"`: the link's own average delivery at `t`.

    `"present truth"` is unfitted persistence from a perfect reading of the
    present, not a ceiling: a fitted forecaster regresses towards the mean
    and can beat it where delivery moves over the horizon.

    Split by series, never by row: neighbouring seconds of one link are
    nearly the same row, so a row split would score memory, not forecasting.
    """

    def cut(series: Sequence[LinkSeries]) -> Windows:
        return concat(
            [
                windows(s, horizon_s=horizon_s, history_s=history_s, warmup_s=warmup_s)
                for s in series
            ]
        )

    fit_on, held = cut(train), cut(test)
    result = {
        "present truth": score(held.present, held.target, held.present, moving=moving)
    }
    forecasters = dict(FORECASTERS)
    if all(s.has_geometry for s in (*train, *test)):
        forecasters.update(GEOMETRY_FORECASTERS)
    for name, (columns, bins) in forecasters.items():
        f = BinnedForecaster.fit(
            fit_on.features, fit_on.target, columns=columns, bins=bins
        )
        result[name] = score(
            f.predict(held.features), held.target, held.present, moving=moving
        )
    return result
