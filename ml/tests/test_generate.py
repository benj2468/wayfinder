"""Generation-side tests.

These use the stand-ins in `fakesim` rather than the real
`wayfinder_sim.scenario.Simulation`: the generator touches only a handful of its
methods, so a fake keeps these tests runnable without SimPy or the PyO3
extension. `tests/test_end_to_end.py` drives the real thing.
"""

from __future__ import annotations

import math
from typing import ClassVar

import pytest
from fakesim import (
    FakeDriver,
    FakeLink,
    FakeMac,
    FakePath,
    FakeRecord,
    FakeSim,
)
from wayfinder_ml import generate
from wayfinder_sim import NoLinkError

ROWS_PER_INSTANT = 2
"""`FakeSim` is two nodes, each knowing one originator — so one row apiece."""


class _FakeChannelSim:
    """Mimics `Simulation.average_delivery`, including its `NoLinkError` for a
    pair with no link between them."""

    def __init__(self, pairs: dict[frozenset[str], float]) -> None:
        self._pairs = pairs

    def average_delivery(self, a: str, b: str) -> float:
        key = frozenset((a, b))
        if key not in self._pairs:
            raise NoLinkError(f"no link between {a!r} and {b!r}")
        return self._pairs[key]


class _BrokenChannelSim:
    """A `Channel.evaluate()` bug raising plain `ValueError` — must not be
    mistaken for `NoLinkError`'s "not linked"."""

    def average_delivery(self, a: str, b: str) -> float:
        raise ValueError("tx_power_dbm must be positive")


def test_channel_graph_covers_both_directions() -> None:
    """The oracle treats edges as directed, so a link must appear twice."""
    sim = _FakeChannelSim({frozenset(("a", "b")): 0.75})

    graph = generate.channel_graph(sim, ["a", "b"])

    assert graph == {("a", "b"): 0.75, ("b", "a"): 0.75}


def test_channel_graph_does_not_swallow_a_genuine_channel_bug() -> None:
    """A `ValueError` that isn't `NoLinkError` is a real bug in the channel
    model, not a topology gap — it must propagate, not vanish as a dropped
    edge."""
    with pytest.raises(ValueError, match="tx_power_dbm"):
        generate.channel_graph(_BrokenChannelSim(), ["a", "b"])


def test_channel_graph_skips_unlinked_pairs() -> None:
    """Nodes with no link between them are simply absent, not zero-probability
    edges — the oracle distinguishes 'no link' from 'dead link' only by
    absence."""
    sim = _FakeChannelSim({frozenset(("a", "b")): 1.0})

    graph = generate.channel_graph(sim, ["a", "b", "c"])

    assert set(graph) == {("a", "b"), ("b", "a")}


def test_channel_graph_is_empty_for_a_single_node() -> None:
    assert generate.channel_graph(_FakeChannelSim({}), ["a"]) == {}


class _SimWithRouter:
    """Stands in for `Simulation`'s router-facing accessors."""

    def __init__(self, driver, macs):
        self._driver, self._macs = driver, macs
        self.env = FakeSim().env

    def driver(self, node):
        return self._driver

    def node_for_mac(self, mac):
        return self._macs.get(mac)


def test_router_snapshot_translates_macs_to_node_names() -> None:
    """Router state is keyed by MAC; the oracle works in node names, so the
    snapshot must be expressed in names or the two cannot be joined."""
    sim = FakeSim()
    sim.env.run(1000)

    snapshot = generate.router_snapshot(sim, "a")

    assert snapshot.node == "a"
    assert snapshot.now_ms == 1000
    assert [o.originator for o in snapshot.originators] == ["b"]
    assert snapshot.originators[0].best_next_hop == "b"
    assert [p.neighbor for p in snapshot.originators[0].paths] == ["b"]
    assert [link.neighbor for link in snapshot.links] == ["b"]


def test_router_snapshot_carries_occupancy_and_neighbor_count() -> None:
    snapshot = generate.router_snapshot(FakeSim(), "a")
    assert snapshot.neighbor_count == 1
    assert snapshot.originator_occupancy == (1, 32)


def test_router_snapshot_rejects_an_unresolvable_mac() -> None:
    """Every MAC in a simulated router belongs to a simulated node. One that
    does not resolve means a real bug, so it must not be quietly dropped."""
    stray = FakeMac("ghost")
    driver = FakeDriver(
        records=[FakeRecord(stray, stray, [FakePath(stray)])], links=[FakeLink(stray)]
    )
    sim = _SimWithRouter(driver, {})

    with pytest.raises(ValueError, match="does not belong to any node"):
        generate.router_snapshot(sim, "a")


def test_router_snapshot_reads_the_ledger_per_destination_and_first_hop() -> None:
    """A ratio belongs to one (destination, first hop) pair: a hop that loses
    traffic for d says nothing about its path to c."""
    b, c, d = FakeMac("b"), FakeMac("c"), FakeMac("d")
    driver = FakeDriver(
        records=[
            FakeRecord(d, b, [FakePath(b), FakePath(c)]),
            FakeRecord(c, b, [FakePath(b)]),
        ],
        links=[FakeLink(b), FakeLink(c)],
        delivery=[(d, b, 0.25, 40), (d, c, None, 3)],
    )

    snapshot = generate.router_snapshot(
        _SimWithRouter(driver, {b: "b", c: "c", d: "d"}), "a"
    )

    to_d, to_c = snapshot.originators
    assert [(p.delivery, p.delivery_judged) for p in to_d.paths] == [
        (0.25, 40),
        (None, 3),
    ]
    assert [(p.delivery, p.delivery_judged) for p in to_c.paths] == [(None, 0)]


def test_router_snapshot_keeps_an_originator_with_no_usable_path() -> None:
    """`best_next_hop` is `None` when the router knows paths to an originator
    but none is selectable yet: on an open mesh, a relay heard only one way
    (#165), and on an authenticated one, a relay still unproven. That is a
    real router state, met on most random fields, so the snapshot keeps it
    as `None` rather than refusing the whole instant."""
    b = FakeMac("b")
    driver = FakeDriver(
        records=[FakeRecord(b, None, [FakePath(b)])], links=[FakeLink(b)]
    )
    sim = _SimWithRouter(driver, {b: "b"})

    snapshot = generate.router_snapshot(sim, "a")

    assert snapshot.originators[0].best_next_hop is None
    assert [p.neighbor for p in snapshot.originators[0].paths] == ["b"]


# --- episode sweep -------------------------------------------------------


def test_episode_rows_samples_the_whole_window_at_the_interval() -> None:
    """A sweep is `sample_instant` on a cadence: both endpoints included, so a
    4 s episode at 1 s yields five instants, not four."""
    sim = FakeSim()

    batch = generate.episode_rows(sim, duration_s=4.0, interval_s=1.0)

    batch.validate()
    assert sim.sampled_at == [0, 1000, 2000, 3000, 4000]
    assert batch.rows == 5 * ROWS_PER_INSTANT


def test_episode_rows_skips_the_warmup_window() -> None:
    """Before a mesh converges its routers hold no candidates and its OGM
    intervals are unestimated, so the earliest instants are noise the model
    would have to unlearn. Warmup runs the clock through them unsampled."""
    sim = FakeSim()

    batch = generate.episode_rows(sim, duration_s=4.0, interval_s=1.0, warmup_s=2.0)

    assert sim.sampled_at == [2000, 3000, 4000]
    assert batch.rows == 3 * ROWS_PER_INSTANT


def test_episode_rows_samples_once_when_the_window_is_a_single_instant() -> None:
    sim = FakeSim()

    batch = generate.episode_rows(sim, duration_s=2.0, interval_s=1.0, warmup_s=2.0)

    assert sim.sampled_at == [2000]
    assert batch.rows == ROWS_PER_INSTANT


def test_episode_rows_never_runs_the_clock_backwards() -> None:
    """`FakeClock` refuses a backwards step exactly as SimPy does; an interval
    finer than the clock's resolution must not trip it."""
    sim = FakeSim()

    generate.episode_rows(sim, duration_s=0.05, interval_s=0.01)

    assert sim.sampled_at == sorted(sim.sampled_at)


def test_episode_rows_rejects_a_non_positive_interval() -> None:
    """Zero would loop forever; negative would walk backwards. Both are
    mistakes worth catching before a sweep starts, not after."""
    with pytest.raises(ValueError, match="interval_s"):
        generate.episode_rows(FakeSim(), duration_s=1.0, interval_s=0.0)


def test_episode_rows_rejects_a_warmup_past_the_end() -> None:
    with pytest.raises(ValueError, match="warmup_s"):
        generate.episode_rows(FakeSim(), duration_s=1.0, interval_s=0.5, warmup_s=2.0)


def test_episodes_walk_consecutive_seeds_from_a_fresh_simulation() -> None:
    """Each episode gets its own simulation, built from its own seed — the
    same seed twice would silently double a row's weight in the dataset."""
    built: list[int] = []

    def build(seed: int) -> FakeSim:
        built.append(seed)
        return FakeSim(seed)

    episodes = list(
        generate.episodes(build, count=3, seed=5, duration_s=1.0, interval_s=1.0)
    )

    assert built == [5, 6, 7]
    assert [e.seed for e in episodes] == [5, 6, 7]
    for episode in episodes:
        episode.batch.validate()
        assert episode.batch.rows == 2 * ROWS_PER_INSTANT


def test_episodes_are_produced_lazily() -> None:
    """Shards are written per episode so a long sweep can be interrupted and
    resumed. That only holds if episodes are yielded as they finish rather
    than accumulated in memory first."""
    built: list[int] = []

    def build(seed: int) -> FakeSim:
        built.append(seed)
        return FakeSim(seed)

    stream = generate.episodes(build, count=3, seed=0, duration_s=1.0, interval_s=1.0)
    next(stream)

    assert built == [0], "only the first episode's simulation has been built"


def test_episodes_rejects_a_non_positive_count() -> None:
    with pytest.raises(ValueError, match="count"):
        list(
            generate.episodes(FakeSim, count=0, seed=0, duration_s=1.0, interval_s=1.0)
        )


class _Captured:
    """An `Insider` as far as the generator reads it."""

    def __init__(self, loss: float) -> None:
        self._loss = loss

    def unicast_loss(self) -> float:
        return self._loss


class _DiamondSim(FakeSim):
    """a reaches d through b (perfect) or c (lossy), and holds both paths; each
    relay in `holders` holds its own link to d. `a`'s row comes first.
    `captured` maps node -> the insider in force."""

    PAIRS: ClassVar[dict[frozenset[str], float]] = {
        frozenset(("a", "b")): 1.0,
        frozenset(("b", "d")): 1.0,
        frozenset(("a", "c")): 0.5,
        frozenset(("c", "d")): 0.5,
    }

    def __init__(
        self, captured: dict[str, _Captured], holders: tuple[str, ...] = ("b", "c")
    ) -> None:
        super().__init__()
        self._captured = captured
        macs = {name: FakeMac(name) for name in self.node_names}
        self._macs = {mac: name for name, mac in macs.items()}
        self._drivers = {name: FakeDriver([], []) for name in self.node_names}
        self._drivers["a"] = FakeDriver(
            records=[
                FakeRecord(
                    macs["d"], macs["b"], [FakePath(macs["b"]), FakePath(macs["c"])]
                )
            ],
            links=[FakeLink(macs["b"]), FakeLink(macs["c"])],
        )
        for relay in holders:
            self._drivers[relay] = FakeDriver(
                [FakeRecord(macs["d"], macs["d"], [FakePath(macs["d"])])],
                [FakeLink(macs["d"])],
            )

    @property
    def node_names(self) -> tuple[str, ...]:
        return ("a", "b", "c", "d")

    def average_delivery(self, a: str, b: str) -> float:
        key = frozenset((a, b))
        if key not in self.PAIRS:
            raise NoLinkError(f"no link between {a!r} and {b!r}")
        return self.PAIRS[key]

    def insider(self, node: str) -> _Captured | None:
        return self._captured.get(node)


SLOT_B, SLOT_C = 0, 1
"""`a`'s candidates toward `d`, in the order its router lists them."""


def test_an_honest_field_labels_the_cheap_relay() -> None:
    batch = generate.sample_instant(_DiamondSim({}))

    assert batch.rows == 3
    assert batch.label[0] == SLOT_B
    assert batch.cost[0, SLOT_B] == pytest.approx(0.0), "two perfect hops lose nothing"


def test_a_path_the_relay_does_not_hold_is_not_labelled() -> None:
    """b's radio reaches d perfectly, but its router holds no path there, so a
    packet handed to b goes nowhere: the label is c (wf-1fad)."""
    batch = generate.sample_instant(_DiamondSim({}, holders=("c",)))

    assert batch.label[0] == SLOT_C
    assert batch.cost[0, SLOT_B] == float("inf")


def test_a_captured_relay_is_not_labelled_best() -> None:
    """The channel to b is perfect, so a channel-only oracle routes through it,
    and b drops every data frame sent that way. The label must name c."""
    batch = generate.sample_instant(_DiamondSim({"b": _Captured(1.0)}))

    batch.validate()
    assert batch.label[0] == SLOT_C
    assert batch.cost[0, SLOT_B] == float("inf")
    assert batch.cost[0, SLOT_C] == pytest.approx(-2 * math.log(0.5))


def test_a_grayhole_relay_is_priced_by_what_it_forwards() -> None:
    """The labels are in `-ln p` (wf-92p2): b forwarding a third of data
    delivers 1/3 against c's 1/4, so b still wins (ETX called it a tie), and
    b forwarding a fifth delivers less than c and must lose."""
    third = generate.sample_instant(_DiamondSim({"b": _Captured(2 / 3)}))
    assert third.cost[0, SLOT_B] == pytest.approx(math.log(3))
    assert third.label[0] == SLOT_B

    fifth = generate.sample_instant(_DiamondSim({"b": _Captured(0.8)}))
    assert fifth.cost[0, SLOT_B] == pytest.approx(math.log(5))
    assert fifth.label[0] == SLOT_C


class _BypassSim(_DiamondSim):
    """wf-13uq's row: a reaches d over a direct 0.884 link, or through b over
    two 0.946 hops. The relay delivers 0.895, the direct link 0.884."""

    PAIRS: ClassVar[dict[frozenset[str], float]] = {
        frozenset(("a", "d")): 0.884,
        frozenset(("a", "b")): 0.946,
        frozenset(("b", "d")): 0.946,
    }

    def __init__(self) -> None:
        super().__init__({}, holders=("b",))
        macs = {name: FakeMac(name) for name in self.node_names}
        self._drivers["a"] = FakeDriver(
            records=[
                FakeRecord(
                    macs["d"], macs["d"], [FakePath(macs["d"]), FakePath(macs["b"])]
                )
            ],
            links=[FakeLink(macs["d"]), FakeLink(macs["b"])],
        )


SLOT_DIRECT, SLOT_RELAY = 0, 1


def test_the_label_is_the_path_that_delivers_most_not_the_fewest_transmissions() -> (
    None
):
    """ETX labelled the direct link (1.13 against 2.11), which imitates the
    per-hop retransmission the mesh does not do (wf-8vpj, wf-92p2). With no
    retransmission the relay delivers more, so it is the label."""
    batch = generate.sample_instant(_BypassSim())

    assert batch.rows == 2
    assert batch.label[0] == SLOT_RELAY
    assert batch.cost[0, SLOT_DIRECT] == pytest.approx(-math.log(0.884), rel=1e-6)
    assert batch.cost[0, SLOT_RELAY] == pytest.approx(-2 * math.log(0.946), rel=1e-6)


def test_labelling_graph_withholds_only_what_each_insider_drops() -> None:
    graph = generate.labelling_graph(
        _DiamondSim({"c": _Captured(0.5)}), ["a", "b", "c", "d"]
    )

    assert graph[("c", "d")] == pytest.approx(0.25)
    assert graph[("c", "a")] == pytest.approx(0.25)
    assert graph[("a", "c")] == pytest.approx(0.5)
    assert graph[("b", "d")] == 1.0


def test_sample_attacked_pairs_each_row_with_its_honest_field_label() -> None:
    """b drops everything: the label moves to c, and the honest label is
    what a channel-only oracle names, b — the route the attack poisoned."""
    rows = generate.sample_attacked(_DiamondSim({"b": _Captured(1.0)}))

    assert rows.batch.rows == 3
    assert rows.batch.label[0] == SLOT_C
    assert rows.honest_label[0] == SLOT_B


def test_sample_attacked_matches_sample_instant_on_an_honest_field() -> None:
    sim = _DiamondSim({})
    rows = generate.sample_attacked(sim)
    plain = generate.sample_instant(sim)

    assert rows.batch.label.tolist() == plain.label.tolist()
    assert rows.honest_label.tolist() == plain.label.tolist()
    assert rows.batch.cost.tolist() == plain.cost.tolist()


def test_attacked_episode_rows_samples_the_same_instants_as_episode_rows() -> None:
    paired = generate.attacked_episode_rows(
        FakeSim(), duration_s=4, interval_s=1, warmup_s=1
    )
    plain = generate.episode_rows(FakeSim(), duration_s=4, interval_s=1, warmup_s=1)

    assert paired.batch.rows == plain.rows == 4 * ROWS_PER_INSTANT
    assert paired.honest_label.shape == (paired.batch.rows,)
    assert paired.honest_label.tolist() == plain.label.tolist()
