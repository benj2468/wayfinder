"""The oracle is the supervision signal: it sees the simulator's true
instantaneous channel graph — per-pair delivery probability the router can
never observe — and computes the next hop a perfectly-informed router would
pick. Training teaches router-visible features to predict it.
"""

from __future__ import annotations

import math

import pytest
from wayfinder_ml import oracle


def test_etx_is_inverse_delivery_probability() -> None:
    """Expected transmission count: a link that delivers half its frames costs
    two transmissions per success."""
    assert oracle.etx(1.0) == pytest.approx(1.0)
    assert oracle.etx(0.5) == pytest.approx(2.0)
    assert oracle.etx(0.25) == pytest.approx(4.0)


def test_etx_of_dead_link_is_infinite() -> None:
    """A zero-delivery link must be unusable, not merely expensive."""
    assert math.isinf(oracle.etx(0.0))


def test_chain_routes_toward_destination() -> None:
    """a - b - c: every node's best next hop is simply the next one along."""
    graph = {("a", "b"): 1.0, ("b", "c"): 1.0}
    hops = oracle.best_next_hops(graph, dest="c")
    assert hops["a"] == "b"
    assert hops["b"] == "c"


def test_destination_has_no_next_hop() -> None:
    graph = {("a", "b"): 1.0}
    assert oracle.best_next_hops(graph, dest="b")["b"] is None


def test_prefers_reliable_two_hop_over_lossy_one_hop() -> None:
    """The whole point of the model. A direct link that delivers 20% of frames
    (ETX 5) is worse than two perfect hops (ETX 2) — but hop-count-flavoured
    metrics prefer the direct link, so this is exactly the case a learned
    scorer should win."""
    graph = {
        ("a", "d"): 0.2,
        ("a", "b"): 1.0,
        ("b", "d"): 1.0,
    }
    assert oracle.best_next_hops(graph, dest="d")["a"] == "b"


def test_prefers_direct_link_when_it_is_actually_good() -> None:
    """The mirror case: the oracle must not simply be biased toward detours."""
    graph = {
        ("a", "d"): 1.0,
        ("a", "b"): 0.5,
        ("b", "d"): 0.5,
    }
    assert oracle.best_next_hops(graph, dest="d")["a"] == "d"


def test_unreachable_node_has_no_next_hop() -> None:
    graph = {("a", "b"): 1.0, ("c", "d"): 1.0}
    hops = oracle.best_next_hops(graph, dest="b")
    assert hops["c"] is None
    assert hops["d"] is None


def test_dead_link_does_not_connect() -> None:
    """A zero-probability edge is present in the graph but must not be treated
    as a usable path."""
    graph = {("a", "b"): 0.0}
    assert oracle.best_next_hops(graph, dest="b")["a"] is None


def test_asymmetric_graph_uses_forward_direction() -> None:
    """Channels can be asymmetric; the cost from `a` toward `dest` must be the
    a->b direction, not b->a."""
    graph = {("a", "b"): 1.0, ("b", "a"): 0.1, ("b", "c"): 1.0}
    assert oracle.best_next_hops(graph, dest="c")["a"] == "b"


def test_path_costs_are_reported() -> None:
    """The per-node cost-to-destination is the raw material for soft targets:
    a row where two candidates are near-equal should not be trained as hard as
    one where the best is clearly better."""
    graph = {("a", "b"): 0.5, ("b", "c"): 0.5}
    costs = oracle.costs_to(graph, dest="c")
    assert costs["c"] == pytest.approx(0.0)
    assert costs["b"] == pytest.approx(2.0)
    assert costs["a"] == pytest.approx(4.0)


def test_a_relay_that_withholds_data_is_priced_by_what_it_forwards() -> None:
    """A captured relay keeps its channel: only what leaves it is lost. Its
    outgoing edges carry its loss, its incoming edges and everyone else's are
    untouched."""
    graph = {("a", "b"): 1.0, ("b", "a"): 1.0, ("b", "d"): 0.8, ("c", "d"): 0.5}

    discounted = oracle.withhold(graph, {"b": 0.5})

    assert discounted == {
        ("a", "b"): 1.0,
        ("b", "a"): pytest.approx(0.5),
        ("b", "d"): pytest.approx(0.4),
        ("c", "d"): 0.5,
    }
    assert graph[("b", "d")] == 0.8, "the input graph is not modified"


def test_the_only_cheap_relay_captured_moves_the_label_to_the_honest_one() -> None:
    """a reaches d through b (perfect) or c (lossy). On the channel alone b
    wins; once b drops every data frame, c is the only route that delivers."""
    graph = {
        ("a", "b"): 1.0,
        ("b", "d"): 1.0,
        ("a", "c"): 0.5,
        ("c", "d"): 0.5,
    }
    assert oracle.best_next_hops(graph, dest="d")["a"] == "b"

    captured = oracle.withhold(graph, {"b": 1.0})

    assert oracle.best_next_hops(captured, dest="d")["a"] == "c"
    assert oracle.costs_to(captured, dest="d")["a"] == pytest.approx(4.0)


def test_withholding_nothing_leaves_the_graph_as_it_was() -> None:
    graph = {("a", "b"): 0.7, ("b", "a"): 0.7}
    assert oracle.withhold(graph, {}) == graph
    assert oracle.withhold(graph, {"a": 0.0}) == graph


@pytest.mark.parametrize("loss", [-0.1, 1.1, math.nan])
def test_a_loss_outside_zero_to_one_is_refused(loss: float) -> None:
    with pytest.raises(ValueError):
        oracle.withhold({("a", "b"): 1.0}, {"a": loss})


# --- delivery cost (wf-8vpj) --------------------------------------------------


def test_delivery_cost_is_minus_log_delivery() -> None:
    """Nothing on wayfinder's data path re-sends a lost frame per hop, so a
    path delivers the product of its hops' deliveries. `-ln p` is the
    additive cost whose sum is `-ln` of that product."""
    assert oracle.delivery_cost(1.0) == pytest.approx(0.0)
    assert oracle.delivery_cost(0.5) == pytest.approx(math.log(2.0))
    assert oracle.delivery_cost(0.5) + oracle.delivery_cost(0.5) == pytest.approx(
        oracle.delivery_cost(0.25)
    )


def test_delivery_cost_of_dead_link_is_infinite() -> None:
    assert math.isinf(oracle.delivery_cost(0.0))


def test_delivery_cost_takes_the_relay_that_delivers_more() -> None:
    """wf-13uq's typical row: a direct link delivering 0.884 against two
    hops of 0.946 each. ETX charges each hop at least one whole
    transmission, so it keeps the direct link (1.13 against 2.11). Without
    per-hop retransmission the relay delivers 0.946² = 0.895 of the frames
    and the direct link 0.884, so the relay is the better next hop."""
    graph = {("a", "d"): 0.884, ("a", "b"): 0.946, ("b", "d"): 0.946}
    assert oracle.best_next_hops(graph, dest="d")["a"] == "d"
    assert oracle.best_next_hops(graph, dest="d", cost=oracle.delivery_cost)["a"] == "b"
    assert oracle.costs_to(graph, dest="d", cost=oracle.delivery_cost)[
        "a"
    ] == pytest.approx(-math.log(0.946**2))


def test_a_tie_on_cost_goes_to_the_shorter_path_so_perfect_links_cannot_loop() -> None:
    """Under `-ln p` a link delivering exactly 1.0 costs nothing, so a path
    through a perfect relay ties with the direct link. Breaking that tie by
    neighbor name alone labels `a -> b` and `b -> a`, a routing loop. Ties go
    to fewer hops first: every hop adds one, so a label can never point back
    along its own path, whatever the costs."""
    graph = {
        (src, dst): 1.0
        for src, dst in [
            ("a", "b"),
            ("b", "a"),
            ("a", "d"),
            ("d", "a"),
            ("b", "d"),
            ("d", "b"),
        ]
    }
    hops = oracle.best_next_hops(graph, dest="d", cost=oracle.delivery_cost)
    assert hops == {"a": "d", "b": "d", "d": None}


def test_a_tie_on_cost_and_hops_still_goes_to_the_smaller_name() -> None:
    """With cost and hop count equal the label stays a deterministic function
    of the graph: the lexicographically smaller neighbor."""
    graph = {("a", "c"): 1.0, ("a", "b"): 1.0, ("b", "d"): 0.5, ("c", "d"): 0.5}
    assert oracle.best_next_hops(graph, dest="d", cost=oracle.delivery_cost)["a"] == "b"
