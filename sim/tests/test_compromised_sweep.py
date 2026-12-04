"""Pins what `sim/scenarios/compromised_sweep.py` measures: delivery between
honest radios as more of a random field's radios are captured, placed
uniformly or on the busiest relays."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from compromised_sweep import (
    FLOWS,
    Episode,
    run_episode,
    showcase,
    summarise,
)
from wayfinder_sim.randomise import draw_field, relay_load
from wayfinder_sim.showcase import showcase_dict

SEED = 2
"""A seven-radio field whose busiest relay carries most of the traffic, so
capturing it shows; drawn once and reused by the slow tests."""


@pytest.fixture(scope="module")
def honest() -> Episode:
    return run_episode(SEED, 0, "uniform")


@pytest.fixture(scope="module")
def central() -> Episode:
    return run_episode(SEED, 1, "central")


def test_an_honest_field_captures_nothing(honest):
    assert honest.captured == ()
    assert honest.drops == 0
    assert honest.delivery > 0.9


def test_flows_run_only_between_honest_radios(central):
    assert len(central.captured) == 1
    assert 0 < len(central.flows) <= FLOWS
    for src, dst in central.flows:
        assert src != dst
        assert src not in central.captured and dst not in central.captured


def test_central_placement_captures_the_busiest_relay(central):
    field = draw_field(SEED)
    load = relay_load([m.position(0.0) for m in field.mobilities], field.radio)
    busiest = max(range(field.node_count), key=lambda i: (load[i], -i))
    assert central.captured == (field.names[busiest],)


def test_a_captured_busiest_relay_costs_honest_delivery(honest, central):
    # The selective forwarder keeps advertising, so it keeps the routes it
    # had and drops what they carry.
    assert central.drops > 0
    assert central.delivery < honest.delivery - 0.2


def test_an_episode_is_deterministic_for_its_seed(central):
    again = run_episode(SEED, 1, "central")
    assert again == central


def _episode(seed: int, insiders: int, placement: str, delivery: float) -> Episode:
    return Episode(
        seed=seed,
        insiders=insiders,
        placement=placement,
        node_count=10,
        captured=tuple(f"n{i}" for i in range(insiders)),
        flows=(("n8", "n9"),),
        delivery=delivery,
        drops=insiders,
    )


SYNTHETIC = {
    ("uniform", 0): [_episode(0, 0, "uniform", 1.0), _episode(1, 0, "uniform", 0.8)],
    ("central", 0): [_episode(0, 0, "uniform", 1.0), _episode(1, 0, "uniform", 0.8)],
    ("uniform", 1): [_episode(0, 1, "uniform", 0.9), _episode(1, 1, "uniform", 0.8)],
    ("central", 1): [_episode(0, 1, "central", 0.4), _episode(1, 1, "central", 0.6)],
}


def test_summarise_pairs_each_seed_with_its_honest_run():
    rows = {(r.placement, r.insiders): r for r in summarise(SYNTHETIC)}

    assert rows["central", 1].mean_delivery == pytest.approx(0.5)
    # Seed 0 loses 0.6, seed 1 loses 0.2: the honest baseline differs per
    # seed, so the loss is taken per seed, not from the means.
    assert rows["central", 1].mean_loss == pytest.approx(0.4)
    assert rows["central", 1].worst_loss == pytest.approx(0.6)
    assert rows["uniform", 1].mean_loss == pytest.approx(0.05)
    assert rows["uniform", 0].mean_loss == 0.0


def test_summarise_refuses_a_count_without_every_seed_paired():
    unpaired = dict(SYNTHETIC)
    unpaired["central", 1] = [_episode(0, 1, "central", 0.4)]
    with pytest.raises(ValueError, match="seed"):
        summarise(unpaired)


def test_showcase_charts_one_series_per_placement_over_the_counts():
    data = showcase_dict(showcase(SYNTHETIC))

    assert data["slug"] == "compromised-sweep"
    assert data["category"] == "security"
    delivery = data["charts"][0]
    assert [s["name"] for s in delivery["series"]] == ["uniform", "central"]
    for series in delivery["series"]:
        assert series["x"] == [0, 1]
    central_series = delivery["series"][1]
    assert central_series["y"] == pytest.approx([0.9, 0.5])
    # Header plus one row per placement and count.
    assert len(data["table"]) == 1 + 4
