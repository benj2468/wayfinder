"""What the next-hop delivery check costs an honest mesh (design 36 §5.4,
tests 14 to 16).

A neighbour that receives less than a quarter of the data sent to it is
refused for a while. These pin that a poor link is not mistaken for an
attacker where that would cost something.
"""

from __future__ import annotations

import dataclasses

import pytest
import wayfinder_py as wf
from wayfinder_sim.channel import ChannelSample, PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.topology import pair, path

SEEDS = range(10)


@dataclasses.dataclass(frozen=True)
class Lossy:
    """Loses `loss` of the frames at random and reports a perfect signal, so
    that nothing but the loss itself can move the route."""

    loss: float

    def evaluate(self, tx, rx, t_s, rng) -> ChannelSample:
        return ChannelSample(
            metrics=wf.PyLinkMetrics(quality=255),
            delivery_probability=1.0 - self.loss,
        )


def _sim(names, links, seed) -> Simulation:
    return Simulation(
        [Node(name, credential=Credential()) for name in names],
        links,
        seed=seed,
        mesh=Mesh(mesh_id=1, root_seed=bytes([7]) * 32),
    )


def _unrouted_and_delivered(links, dest, seed) -> tuple[float, float]:
    """How much of a 300 s stream from `a` to `dest` found no route, and how
    much of it arrived."""
    names = sorted({end for link in links for end in link.endpoints})
    sim = _sim(names, links, seed)
    flow = sim.stream("a", dest, rate_hz=10.0, start_s=20.0, duration_s=300.0)
    sim.run(until_s=20.0)
    unrouted = 0
    for i in range(1, 601):
        sim.run(until_s=20.0 + i * 0.5)
        unrouted += sim.next_hop("a", dest) is None
    return unrouted / 600, flow.delivery_ratio()


def _mean(links, dest) -> tuple[float, float]:
    runs = [_unrouted_and_delivered(links, dest, seed) for seed in SEEDS]
    return tuple(sum(column) / len(runs) for column in zip(*runs, strict=True))


def test_a_very_lossy_only_path_is_not_cut_off():
    """At 70% loss the check fails now and then. With no other way to go,
    refusing the neighbour would lose what still gets through: without the
    check, 8% arrives and 212 s of 300 have no route."""
    links = [pair("a", "b", Lossy(0.7)), pair("b", "c", PerfectWire())]
    unrouted, delivered = _mean(links, "c")
    assert unrouted < 0.8
    assert delivered > 0.065


def test_two_lossy_ways_are_never_both_refused():
    """Each is the other's alternative. Counting a refused neighbour as one
    would refuse both, for hours once the strikes add up."""
    links = [
        pair("a", "b", Lossy(0.7)),
        pair("a", "c", Lossy(0.7)),
        pair("b", "d", PerfectWire()),
        pair("c", "d", PerfectWire()),
    ]
    unrouted, delivered = _mean(links, "d")
    assert unrouted < 0.75
    assert delivered > 0.08


def test_a_lossy_link_with_an_alternative_never_strands_the_route():
    """The direct link loses half. Without the check 69% arrives, and a route
    is always there."""
    links = [
        pair("a", "b", Lossy(0.5)),
        pair("a", "c", PerfectWire()),
        pair("c", "b", PerfectWire()),
    ]
    unrouted, delivered = _mean(links, "b")
    assert unrouted == 0.0
    assert delivered > 0.65


def _time_to_route(hops: int, seed: int) -> float:
    names = [f"n{i}" for i in range(hops + 1)]
    sim = _sim(names, path(names, PerfectWire()), seed)
    t_s = 0.0
    while sim.next_hop(names[0], names[-1]) is None:
        t_s += 0.05
        assert t_s < 10.0, "no route"
        sim.run(until_s=t_s)
    return t_s


@pytest.mark.parametrize(("hops", "limit_s"), [(1, 0.7), (4, 1.3)])
def test_the_extra_proof_round_costs_a_cold_start_one_interval(hops, limit_s):
    """A first answer sets a baseline and the second is credited, one `i_min`
    (200 ms) later. Every node proves its neighbours at once, so a long path
    does not pay that per hop: without the check, 0.35 s and 0.7 s at worst."""
    assert max(_time_to_route(hops, seed) for seed in SEEDS) <= limit_s
