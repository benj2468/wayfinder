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
    require_routes,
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


def test_an_honest_episode_is_its_own_baseline(honest):
    assert honest.honest_delivery == honest.delivery


def test_an_attacked_episode_is_measured_against_its_own_flows_run_honest(central):
    # The attacked run skips pairs with a captured end, so the seed's plain
    # honest run streams different pairs; the baseline must be these pairs.
    same_flows = run_episode(SEED, 0, "uniform", flows=central.flows)
    assert same_flows.flows == central.flows
    assert same_flows.captured == ()
    assert central.honest_delivery == same_flows.delivery
    assert central.loss == pytest.approx(central.honest_delivery - central.delivery)


def test_an_episode_refuses_flows_with_a_captured_end(central):
    victim = central.captured[0]
    honest_peer = central.flows[0][0]
    with pytest.raises(ValueError, match="captured"):
        run_episode(SEED, 1, "central", flows=((victim, honest_peer),))


def test_require_routes_refuses_a_flow_unrouted_at_onset():
    # An unconverged flow's silence is not the attack's doing: the episode
    # must say so rather than report it as loss.
    routed = {("a", "b")}
    flows = (("a", "b"), ("b", "c"))
    with pytest.raises(RuntimeError, match=r"no route.*\('b', 'c'\)"):
        require_routes(lambda s, d: (s, d) in routed, flows, seed=7)


def test_require_routes_passes_a_converged_field():
    require_routes(lambda s, d: True, (("a", "b"), ("b", "c")), seed=7)


def _episode(
    seed: int,
    insiders: int,
    placement: str,
    delivery: float,
    honest_delivery: float | None = None,
) -> Episode:
    return Episode(
        seed=seed,
        insiders=insiders,
        placement=placement,
        node_count=10,
        captured=tuple(f"n{i}" for i in range(insiders)),
        flows=(("n8", "n9"),),
        delivery=delivery,
        honest_delivery=delivery if honest_delivery is None else honest_delivery,
        drops=insiders,
    )


SYNTHETIC = {
    ("uniform", 0): [_episode(0, 0, "uniform", 1.0), _episode(1, 0, "uniform", 0.8)],
    ("central", 0): [_episode(0, 0, "uniform", 1.0), _episode(1, 0, "uniform", 0.8)],
    ("uniform", 1): [
        _episode(0, 1, "uniform", 0.9, honest_delivery=1.0),
        _episode(1, 1, "uniform", 0.8, honest_delivery=0.8),
    ],
    ("central", 1): [
        _episode(0, 1, "central", 0.4, honest_delivery=1.0),
        _episode(1, 1, "central", 0.6, honest_delivery=0.8),
    ],
}


def test_summarise_takes_each_loss_against_the_episodes_own_baseline():
    rows = {(r.placement, r.insiders): r for r in summarise(SYNTHETIC)}

    assert rows["central", 1].mean_delivery == pytest.approx(0.5)
    # Seed 0 loses 0.6, seed 1 loses 0.2: the honest baseline differs per
    # seed, so the loss is taken per episode, not from the means.
    assert rows["central", 1].mean_loss == pytest.approx(0.4)
    assert rows["central", 1].worst_loss == pytest.approx(0.6)
    assert rows["uniform", 1].mean_loss == pytest.approx(0.05)
    assert rows["uniform", 0].mean_loss == 0.0


def test_summarise_ignores_the_seeds_count_zero_run_for_attacked_losses():
    # The count-0 run streamed other pairs; an episode whose own flows ran
    # honest at 0.7 lost 0.3, not the 0.6 a count-0 subtraction would give.
    swept = dict(SYNTHETIC)
    swept["central", 1] = [
        _episode(0, 1, "central", 0.4, honest_delivery=0.7),
        _episode(1, 1, "central", 0.6, honest_delivery=0.8),
    ]
    rows = {(r.placement, r.insiders): r for r in summarise(swept)}
    assert rows["central", 1].mean_loss == pytest.approx(0.25)
    assert rows["central", 1].worst_loss == pytest.approx(0.3)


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
