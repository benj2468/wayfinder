"""End-to-end: a real simulation of real routers produces trainable rows.

Every other test in this suite uses fakes so it can run with only numpy. This
one deliberately does not — it drives `wayfinder_sim`, which drives real
`wayfinder_py.PyDriver`s, and asserts that what comes out the far end is a
valid `FeatureBatch`. It is the only test that would catch the two halves
drifting apart.

Skipped where SimPy or the PyO3 extension are absent, matching how
`sim/tests` gates its own SimPy-touching cases.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")
pytest.importorskip("wayfinder_py")

from wayfinder_ml import generate, oracle, scenarios, schema, stats
from wayfinder_sim.channel import FreeSpacePathLoss, PerfectWire
from wayfinder_sim.fading import Faded, Fading
from wayfinder_sim.insider import Insider
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import diamond, pair, path

SCENARIO_DIR = Path(__file__).resolve().parents[2] / "sim" / "scenarios"
"""The repo's own scenarios — the ones `wayfinder-ml generate` is pointed at
in anger."""


def _converged_pair() -> Simulation:
    nodes = [Node(n, trickle=(50, 500)) for n in ("a", "b")]
    sim = Simulation(nodes, [pair("a", "b", PerfectWire())], seed=0)
    sim.run(until_s=3.0, sample_interval_ms=50)
    return sim


def test_snapshot_of_a_real_router_has_the_learned_originator() -> None:
    snapshot = generate.router_snapshot(_converged_pair(), "a")

    assert snapshot.node == "a"
    assert [o.originator for o in snapshot.originators] == ["b"]
    assert snapshot.originators[0].best_next_hop == "b"
    assert snapshot.originators[0].paths[0].neighbor == "b"


def test_channel_graph_of_a_perfect_wire_is_certain_delivery() -> None:
    graph = generate.channel_graph(_converged_pair(), ["a", "b"])
    assert graph == {("a", "b"): 1.0, ("b", "a"): 1.0}


def test_channel_graph_of_a_faded_link_does_not_follow_its_echoes() -> None:
    """wf-lb7e: a label read from one channel sample follows the multipath of
    that instant. Between two radios that stand still the label must be the
    same at every instant, and be the link's long-run delivery."""
    radio = FreeSpacePathLoss(noise_sigma_db=1.5)
    channel = Faded(radio, Fading(shadow_sigma_db=6.0, rician_k_db=0.0), seed=3)
    a, b = Vec3(0.0, 0.0, 2.0), Vec3(500.0, 40.0, 2.0)
    nodes = [Node("a", Static(a)), Node("b", Static(b))]
    sim = Simulation(nodes, [pair("a", "b", channel)], seed=0)

    graphs = []
    for t_s in (1.0, 1.4, 2.3, 3.1):
        sim.run(until_s=t_s, sample_interval_ms=50)
        graphs.append(generate.channel_graph(sim, ["a", "b"]))

    assert all(g == graphs[0] for g in graphs)
    assert graphs[0][("a", "b")] == pytest.approx(channel.average_delivery(a, b))


def test_sample_instant_produces_a_valid_labelled_batch() -> None:
    batch = generate.sample_instant(_converged_pair())

    batch.validate()
    assert batch.rows == 2, "one row per node, each knowing one originator"
    assert all(label != schema.NO_LABEL for label in batch.label), (
        "on a two-node wire the only candidate is also the oracle's choice"
    )


def test_three_hop_chain_labels_the_relay_as_next_hop() -> None:
    """The end-to-end claim that matters: on a chain a-b-c, the oracle's next
    hop from `a` to `c` is `b`, and that must be the slot the label selects."""
    nodes = [Node(n, trickle=(50, 500)) for n in ("a", "b", "c")]
    sim = Simulation(nodes, path(["a", "b", "c"], PerfectWire()), seed=0)
    sim.run(until_s=6.0, sample_interval_ms=50)

    snapshot = generate.router_snapshot(sim, "a")
    to_c = next(o for o in snapshot.originators if o.originator == "c")
    assert to_c.best_next_hop == "b", "BATMAN itself relays via b"

    batch = generate.sample_instant(sim)
    batch.validate()
    assert batch.rows > 0


def test_a_relay_captured_mid_episode_loses_the_label_from_its_onset() -> None:
    """On a perfect diamond a-{b,c}-d the oracle breaks the tie toward b. From
    the moment b starts dropping data the label must move to c, even though
    b still advertises perfectly and BATMAN keeps routing through it."""
    nodes = [Node(n, trickle=(50, 500)) for n in ("a", "b", "c", "d")]
    sim = Simulation(nodes, diamond("a", "b", "c", "d", PerfectWire()), seed=0)
    sim.misbehave("b", Insider.selective_forwarding(), at_s=4.0)
    names = list(sim.node_names)

    sim.env.run(until=3000)
    before = generate.labelling_graph(sim, names)
    assert oracle.best_next_hops(before, "d")["a"] == "b"

    sim.env.run(until=6000)
    after = generate.labelling_graph(sim, names)
    assert oracle.best_next_hops(after, "d")["a"] == "c"


def test_the_source_sees_a_selective_forwarder_in_its_delivery_column() -> None:
    """The signal the OGM columns lack: the relay a's stream crosses drops all
    data from 4 s and keeps its TQ, and a's own row for it says so."""
    nodes = [Node(n, trickle=(50, 500), track_data=True) for n in ("a", "b", "c", "d")]
    sim = Simulation(nodes, diamond("a", "b", "c", "d", PerfectWire()), seed=0)
    for relay in ("b", "c"):
        sim.misbehave(relay, Insider.selective_forwarding(), at_s=4.0)
    sim.stream("a", "d", rate_hz=20.0, start_s=1.0, duration_s=60.0)

    def seen() -> list[tuple[float | None, int]]:
        to_d = next(
            o
            for o in generate.router_snapshot(sim, "a").originators
            if o.originator == "d"
        )
        return [(p.delivery, p.delivery_judged) for p in to_d.paths]

    sim.env.run(until=3900)
    assert all(ratio in (None, 1.0) for ratio, _ in seen())
    assert any(ratio == 1.0 and judged > 0 for ratio, judged in seen())

    sim.env.run(until=15000)
    assert min(ratio for ratio, _ in seen() if ratio is not None) < 0.5


def test_episode_rows_sweeps_a_real_simpy_clock() -> None:
    """The sweep steps `sim.env` directly, so the one thing a fake cannot
    check is that SimPy accepts those steps — sub-second intervals land on
    fractional milliseconds, and SimPy refuses a step that does not advance."""
    nodes = [Node(n, trickle=(50, 500)) for n in ("a", "b", "c")]
    sim = Simulation(nodes, path(["a", "b", "c"], PerfectWire()), seed=0)

    batch = generate.episode_rows(sim, duration_s=6.0, interval_s=0.5, warmup_s=2.0)

    batch.validate()
    assert sim.env.now == 6000
    assert batch.rows > 0
    assert stats.labelled_fraction(batch) > 0


def test_a_scenario_run_writes_rows_from_a_repo_scenario(tmp_path) -> None:
    """The whole command, on the real thing: resolve `drone_relay.py`, sweep
    it, and get a dataset back."""
    scenario = scenarios.load(str(SCENARIO_DIR / "drone_relay.py"))

    episodes = list(
        generate.episodes(
            scenario.build, count=2, seed=0, duration_s=20.0, interval_s=5.0
        )
    )

    assert [e.seed for e in episodes] == [0, 1]
    for episode in episodes:
        episode.batch.validate()
        assert episode.batch.rows > 0


def test_repo_scenarios_load_without_a_plotting_stack() -> None:
    """Generation wants `build_simulation` and nothing else. A scenario that
    imports matplotlib at module scope makes a headless generation box need a
    plotting stack it will never draw with — so the repo's own scenarios keep
    those imports inside their plotting functions, and this is the test that
    notices when one drifts back."""
    if "matplotlib" in sys.modules:
        pytest.skip("matplotlib already imported by another test or plugin")

    for name in ("drone_relay", "satellite_relay"):
        scenario = scenarios.load(str(SCENARIO_DIR / f"{name}.py"))

        assert scenario.name == name
        assert scenario.duration_s and scenario.duration_s > 0
        assert scenario.build(0).node_names, "the factory builds a real Simulation"

    assert "matplotlib" not in sys.modules


def test_random_field_episodes_are_different_topologies() -> None:
    """`random_field.py` exists so that `--episodes N` sweeps N topologies,
    not N runs of one: its seed draws the node count and placement, and every
    episode still yields valid rows."""
    scenario = scenarios.load(str(SCENARIO_DIR / "random_field.py"))
    assert scenario.duration_s and scenario.duration_s > 0

    sizes = {len(scenario.build(seed).node_names) for seed in range(6)}
    assert len(sizes) > 1

    (episode,) = generate.episodes(
        scenario.build, count=1, seed=0, duration_s=20.0, interval_s=5.0
    )
    episode.batch.validate()
    assert episode.batch.rows > 0


def test_random_field_has_a_faded_version_of_each_episode() -> None:
    """`random_field.py:build_faded_simulation` keeps the seed's radios and puts
    them in a place that fades (design 57)."""
    clean = scenarios.load(str(SCENARIO_DIR / "random_field.py"))
    faded = scenarios.load(
        str(SCENARIO_DIR / "random_field.py") + ":build_faded_simulation"
    )
    for seed in range(3):
        assert faded.build(seed).node_names == clean.build(seed).node_names

    (episode,) = generate.episodes(
        faded.build, count=1, seed=0, duration_s=30.0, interval_s=5.0
    )
    episode.batch.validate()
    assert episode.batch.rows > 0


def test_random_field_has_an_attacked_twin_of_each_episode() -> None:
    """`random_field.py:build_attacked_simulation` captures a radio on the same
    field `build_simulation` draws for that seed, so a clean and an attacked
    dataset pair episode for episode."""
    clean = scenarios.load(str(SCENARIO_DIR / "random_field.py"))
    attacked = scenarios.load(
        str(SCENARIO_DIR / "random_field.py") + ":build_attacked_simulation"
    )
    for seed in range(3):
        assert attacked.build(seed).node_names == clean.build(seed).node_names

    (episode,) = generate.episodes(
        attacked.build, count=1, seed=0, duration_s=30.0, interval_s=5.0
    )
    episode.batch.validate()
    assert episode.batch.rows > 0


def test_random_field_has_a_central_attack_twin_of_each_episode() -> None:
    """`random_field.py:build_central_attack_simulation` is the same field with
    the busiest relay captured, so it pairs with the clean and uniformly
    attacked datasets episode for episode."""
    clean = scenarios.load(str(SCENARIO_DIR / "random_field.py"))
    central = scenarios.load(
        str(SCENARIO_DIR / "random_field.py") + ":build_central_attack_simulation"
    )
    for seed in range(3):
        assert central.build(seed).node_names == clean.build(seed).node_names

    (episode,) = generate.episodes(
        central.build, count=1, seed=0, duration_s=30.0, interval_s=5.0
    )
    episode.batch.validate()
    assert episode.batch.rows > 0
