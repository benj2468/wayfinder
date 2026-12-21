"""What an insider changes in what the routers can observe: each attacked
field run beside its honest twin (`insider_twin`)."""

from __future__ import annotations

import dataclasses

import numpy as np
import pytest
from wayfinder_ml import schema
from wayfinder_ml.insider_twin import TwinTrace, report, same_observation
from wayfinder_ml.schema import CANDIDATE_FEATURES, MAX_PATHS


def _batch(rows: int, value: float = 0.5) -> schema.FeatureBatch:
    mask = np.zeros((rows, MAX_PATHS), bool)
    mask[:, :2] = True
    return schema.FeatureBatch(
        candidates=np.full(
            (rows, MAX_PATHS, len(CANDIDATE_FEATURES)), value, np.float32
        ),
        mask=mask,
        context=np.zeros((rows, len(schema.CONTEXT_FEATURES)), np.float32),
        label=np.zeros(rows, np.int8),
        cost=np.where(mask, 1.0, np.inf).astype(np.float32),
    )


def test_equal_batches_are_the_same_observation() -> None:
    assert same_observation(_batch(3), _batch(3))


def test_the_label_is_not_part_of_the_observation() -> None:
    # The oracle's label and costs are ground truth, not router state: an
    # attack moves them without the router seeing anything.
    moved = _batch(3)
    moved = dataclasses.replace(
        moved, label=np.ones(3, np.int8), cost=np.full_like(moved.cost, 7.0)
    )
    assert same_observation(_batch(3), moved)


@pytest.mark.parametrize("field", ["candidates", "mask", "context"])
def test_any_router_visible_difference_is_a_different_observation(field) -> None:
    a, b = _batch(2), _batch(2)
    changed = getattr(b, field).copy()
    if field == "mask":
        changed[0, 2] = True  # a third candidate heard; slot 0 stays the label's
    else:
        changed.flat[0] = 0.25
    b = dataclasses.replace(b, **{field: changed})
    assert not same_observation(a, b)


def test_a_different_row_count_is_a_different_observation() -> None:
    assert not same_observation(_batch(2), _batch(3))


def _trace(seed, behaviour, differs, moved, onset_s=2.0) -> TwinTrace:
    instants = np.arange(len(differs), dtype=float)
    return TwinTrace(
        seed=seed,
        behaviour=behaviour,
        onset_s=onset_s,
        instants=instants,
        differs=np.asarray(differs, bool),
        moved=np.asarray(moved, np.int64),
    )


def test_a_trace_counts_differences_and_unobservable_moved_rows_by_onset() -> None:
    trace = _trace(1, "blackhole", [False, False, False, True, True], [0, 0, 4, 2, 1])

    assert trace.pre_onset_differences == 0
    assert (trace.post_onset_instants, trace.post_onset_differences) == (3, 2)
    assert trace.moved_rows == 7
    # Only the instant at onset looked the same as the honest twin.
    assert trace.unobservable_moved_rows == 4


def test_report_groups_by_behaviour_with_a_line_for_all() -> None:
    quiet = _trace(1, "selective_forwarding", [False] * 4, [0, 0, 3, 3])
    silent = _trace(2, "blackhole", [False, False, True, True], [0, 0, 1, 1])

    lines = {line["behaviour"]: line for line in report([quiet, silent])}

    assert list(lines) == ["blackhole", "selective_forwarding", "all"]
    sf = lines["selective_forwarding"]
    assert (sf["episodes"], sf["episodes_differing"]) == (1, 0)
    assert (sf["post_onset_instants"], sf["post_onset_differences"]) == (2, 0)
    assert (sf["moved_rows"], sf["unobservable_moved_rows"]) == (6, 6)
    assert sf["pre_onset_differences"] == 0
    bh = lines["blackhole"]
    assert (bh["episodes_differing"], bh["unobservable_moved_rows"]) == (1, 0)
    every = lines["all"]
    assert (every["episodes"], every["moved_rows"]) == (2, 8)
    assert every["unobservable_moved_rows"] == 6


# --- the half that drives a real simulation ---------------------------------


@pytest.fixture
def sim_modules():
    pytest.importorskip("simpy")
    pytest.importorskip("wayfinder_py")
    from wayfinder_ml import insider_twin
    from wayfinder_sim.randomise import AttackRanges, FieldRanges, draw_field

    return insider_twin, AttackRanges, FieldRanges, draw_field


def _field(sim_modules, behaviour: str):
    _, AttackRanges, FieldRanges, draw_field = sim_modules
    return draw_field(
        2,
        FieldRanges(nodes=(6, 6), side_m=(900.0, 900.0)),
        attack=AttackRanges(
            onset_s=(10.0, 10.0), placement="central", behaviours=(behaviour,)
        ),
    )


def test_the_honest_twin_is_the_same_field_without_its_insiders(sim_modules) -> None:
    insider_twin = sim_modules[0]
    field = _field(sim_modules, "selective_forwarding")

    twin = insider_twin.honest_twin(field)

    assert field.insiders and twin.insiders == ()
    assert dataclasses.replace(field, insiders=()) == twin


def test_a_selective_forwarder_on_a_quiet_field_changes_nothing_a_router_sees(
    sim_modules,
) -> None:
    # It moves the oracle's answer, so there is something to catch ...
    trace = sim_modules[0].trace(
        _field(sim_modules, "selective_forwarding"),
        duration_s=30.0,
        interval_s=1.0,
        warmup_s=5.0,
    )
    assert trace.moved_rows > 0
    # ... and nothing on any router differs from the field it never turned on.
    assert trace.post_onset_instants > 0
    assert not trace.differs.any()
    assert trace.unobservable_moved_rows == trace.moved_rows


def test_a_blackhole_is_seen_from_onset_and_not_before(sim_modules) -> None:
    trace = sim_modules[0].trace(
        _field(sim_modules, "blackhole"),
        duration_s=30.0,
        interval_s=1.0,
        warmup_s=5.0,
    )
    assert trace.pre_onset_differences == 0
    assert trace.post_onset_differences > 0
