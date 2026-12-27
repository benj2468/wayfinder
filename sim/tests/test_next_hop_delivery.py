"""What the next-hop delivery check costs an honest mesh (design 36 §5.4,
tests 14 to 16).

A neighbour that receives less than a quarter of the data sent to it is
refused for a while. These pin that a poor link is not mistaken for an
attacker where that would cost something.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable

import pytest
import wayfinder_py as wf
from wayfinder_sim.channel import ChannelSample, PerfectWire
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import DEFAULT_TRICKLE, Node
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


def _sim(names, links, seed, trickle=DEFAULT_TRICKLE) -> Simulation:
    return Simulation(
        [
            Node(
                name,
                credential=Credential(),
                mobility=Static(Vec3(x=float(i))),
                trickle=trickle,
            )
            for i, name in enumerate(names)
        ],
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
    """Each is the other's alternative, and each fails the check now and then.
    A node that stopped using both would be cut off, for hours once the strikes
    add up."""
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


@dataclasses.dataclass(frozen=True)
class UpWhile:
    """A perfect link while `up(t_s)` holds, and no link otherwise."""

    up: Callable[[float], bool]

    def evaluate(self, tx, rx, t_s, rng) -> ChannelSample:
        return Lossy(0.0 if self.up(t_s) else 1.0).evaluate(tx, rx, t_s, rng)


@dataclasses.dataclass(frozen=True)
class OneWay:
    """Carries every frame toward smaller `x`, and none the other way."""

    def evaluate(self, tx, rx, t_s, rng) -> ChannelSample:
        return Lossy(0.0 if rx.x < tx.x else 1.0).evaluate(tx, rx, t_s, rng)


def test_a_node_moving_between_two_relays_keeps_a_route():
    """`a` is in reach of `b` for 20 s, then of `c` for 20 s, and so on. The
    first answer of a relay that is back reports every frame lost while it was
    away. Refusing it must not hold `a` to the relay it has just left: without
    the check 87% arrives, and a route is always there."""
    links = [
        pair("a", "b", UpWhile(lambda t_s: t_s % 40 < 20)),
        pair("a", "c", UpWhile(lambda t_s: t_s % 40 >= 20)),
        pair("b", "d", PerfectWire()),
        pair("c", "d", PerfectWire()),
    ]
    unrouted, delivered = _mean(links, "d")
    assert unrouted < 0.01
    assert delivered > 0.86


def test_a_link_that_drops_out_is_used_again_when_it_returns():
    """The direct link is down for the last 20 s of every minute, and the
    detour is poor. Time the neighbour was out of reach counts toward its
    refusal: without the check 68% arrives, and without that rule 60%."""
    links = [
        pair("a", "d", UpWhile(lambda t_s: t_s % 60 < 40)),
        pair("a", "c", Lossy(0.5)),
        pair("c", "d", Lossy(0.5)),
    ]
    _, delivered = _mean(links, "d")
    assert delivered > 0.64


def test_a_neighbour_that_cannot_hear_us_is_no_alternative():
    """`a` hears `c`, but `c` never hears `a`, so the poor link to `b` is the
    only way out. Without the check, 8% arrives and 213 s of 300 have no
    route."""
    links = [
        pair("a", "b", Lossy(0.7)),
        pair("b", "c", PerfectWire()),
        pair("a", "c", OneWay()),
    ]
    unrouted, delivered = _mean(links, "b")
    assert unrouted < 0.78
    assert delivered > 0.065


def _segment(names) -> list:
    """Every node of `names` hears every other."""
    return [
        pair(a, b, PerfectWire()) for i, a in enumerate(names) for b in names[i + 1 :]
    ]


def _many_to_one(links, sources, dest, rate_hz) -> tuple[float, float]:
    """The share of 300 s of traffic from every source to `dest` that arrived,
    and how many times each packet was sent, over the seeds' mean."""
    names = sorted({end for link in links for end in link.endpoints})
    sent = arrived = on_air = 0
    for seed in range(4):
        sim = _sim(names, links, seed)
        flows = [
            sim.stream(s, dest, rate_hz=rate_hz, start_s=20.0, duration_s=300.0)
            for s in sources
        ]
        sim.run(until_s=321.0)
        for flow in flows:
            sent += len(flow.sent)
            arrived += len(flow.received)
            on_air += sum(len(flow.hops(seq)) for seq, _ in flow.sent)
    return arrived / sent, on_air / sent


FIVE_S_OUTAGES = UpWhile(lambda t_s: t_s < 60 or t_s % 60 >= 5)


def test_a_refused_only_way_starts_no_loop():
    """`w`, `x` and `a` hear each other, and `a` has the only way on. It is
    down 5 s in 60, so `a` refuses `b` when `b` is back, and offers its route
    as a last resort. `w` and `x` then offer `a` that same route. Taking it
    sends the data round in circles. Without the check, 90% arrives and each
    packet is sent 2.6 times."""
    links = [
        *_segment(["w", "x", "a"]),
        pair("a", "b", FIVE_S_OUTAGES),
        pair("b", "d", PerfectWire()),
    ]
    delivered, sent_each = _many_to_one(links, ["w", "x", "a"], "d", 5.0)
    assert sent_each < 2.9
    assert delivered > 0.88


@pytest.mark.parametrize("behind", [2, 3])
def test_nodes_that_share_a_relay_do_not_both_refuse_it(behind):
    """They hear each other, and `b` is the only way on for all of them. `b`
    repeats each one's adverts to the others, so it does not look like the only
    way to *them*. Without the check, 90% and 91% arrives, and each packet is
    sent 1.9 and 2.1 times. Three nodes may hand the data round for up to three
    adverts before they take the relay back, which makes it 2.6."""
    nodes = [f"n{i}" for i in range(behind)]
    links = [
        *_segment(nodes),
        *(pair(n, "b", FIVE_S_OUTAGES) for n in nodes),
        pair("b", "g", PerfectWire()),
    ]
    delivered, sent_each = _many_to_one(links, nodes, "g", 10.0)
    assert delivered > 0.88
    assert sent_each < 2.9


@pytest.mark.known_bug("wf-lnfr", raises=AssertionError)
def test_nodes_that_refuse_their_relay_do_not_route_through_each_other():
    """The nodes share a relay as above, with adverts up to 32 s apart. After an
    outage all three refuse it at about the same time. What each last heard from
    the others was offered while they used the relay, so taking it closes a
    loop, and the next advert that could end it is up to 32 s away. Whether this
    happens depends on where in the schedule the outage starts: at 1,215 s it
    sent every packet round until its TTL ran out, for 43 to 54 s. The mean over
    the run hides that, so this looks at the longest stretch."""
    nodes = ["n0", "n1", "n2"]
    outages = UpWhile(lambda t_s: t_s < 315 or (t_s - 315) % 900 >= 30)
    links = [
        *_segment(nodes),
        *(pair(n, "b", outages) for n in nodes),
        pair("b", "g", PerfectWire()),
    ]
    for seed in range(4):
        sim = _sim([*nodes, "b", "g"], links, seed, trickle=(200, 32_000))
        flows = [
            sim.stream(n, "g", rate_hz=5.0, start_s=20.0, duration_s=1280.0)
            for n in nodes
        ]
        sim.run(until_s=1301.0)
        looped = {
            int(t_s)
            for flow in flows
            for seq, t_s in flow.sent
            if len(flow.hops(seq)) > 10
        }
        longest = stretch = 0
        for t_s in range(1301):
            stretch = stretch + 1 if t_s in looped else 0
            longest = max(longest, stretch)
        assert longest <= 3, f"seed {seed}: data looped for {longest} s on end"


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
