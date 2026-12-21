"""Keyed channel draws (`Simulation(draws="keyed")`).

Under the default `"shared"` draws every reception's fading and delivery draw
comes off one stream of the seed, so a frame that one run sends and its twin
does not shifts every draw after it, on every link. An insider that only
withholds data then moves routers that never hear it, through the dice rather
than through the attack (wf-ef7w). Keyed draws give each reception its own
stream, keyed by the seed, the link, the sender, the receiver, the instant
and the frame, so they depend on nothing else that went on the air.

Each case runs two segments in one simulation, 5 km apart and sharing no
link: an `hq — relay — team` line with `team` streaming to `hq` across
`relay`, and a quiet `x — y — z` line carrying only OGMs."""

from __future__ import annotations

import itertools

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.insider import Insider
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import DRAWS, Simulation
from wayfinder_sim.topology import shared_lan

NAMES = ("hq", "relay", "team")
QUIET = ("x", "y", "z")
ATTACK_AT_S = 20.0
END_S = 45.0
FADING = FreeSpacePathLoss(tx_power_dbm=20.0, noise_sigma_db=3.0)
"""Strong ~500 m hops and a marginal ~1 km one, with enough fading that every
reception's draw matters."""


def field(
    insider: Insider | None,
    *,
    draws: str,
    seed: int = 0,
    radio: FreeSpacePathLoss = FADING,
):
    """Both segments, the stream, and the insider (if any) on `relay` from
    `ATTACK_AT_S`: `(sim, flow)`."""
    nodes = [
        Node(name, mobility=Static(Vec3(500.0 * i, y, 2.0)))
        for y, names in ((0.0, NAMES), (5000.0, QUIET))
        for i, name in enumerate(names)
    ]
    links = shared_lan(list(NAMES), radio) + shared_lan(list(QUIET), radio)
    sim = Simulation(nodes, links, seed=seed, draws=draws)
    flow = sim.stream("team", "hq", rate_hz=10.0, start_s=10.0, duration_s=END_S - 10.0)
    if insider is not None:
        sim.misbehave("relay", insider, at_s=ATTACK_AT_S)
    return sim, flow


def routing_state(sim: Simulation, names: tuple[str, ...]) -> tuple:
    """What every router in `names` reports about every other: TQ and route."""
    return tuple(
        (sim.tq_to(a, b), sim.route_path(a, b))
        for a, b in itertools.permutations(names, 2)
    )


def differing(a: Simulation, b: Simulation, names: tuple[str, ...]) -> int:
    """At how many half-second instants from onset to the end the two runs'
    `names` routers disagree."""
    count = 0
    for tenth in range(int(ATTACK_AT_S * 10), int(END_S * 10) + 1, 5):
        a.run(until_s=tenth / 10.0)
        b.run(until_s=tenth / 10.0)
        count += routing_state(a, names) != routing_state(b, names)
    return count


DATA_ONLY = pytest.mark.parametrize(
    "insider",
    [Insider.selective_forwarding(), Insider.grayhole(0.5)],
    ids=["selective-forwarding", "grayhole"],
)


@DATA_ONLY
def test_keyed_draws_keep_what_an_insider_withholds_off_a_segment_it_never_reaches(
    insider,
):
    attacked, _ = field(insider, draws="keyed")
    twin, _ = field(None, draws="keyed")
    assert differing(attacked, twin, QUIET) == 0
    assert attacked.insider_drops("relay") > 0


@DATA_ONLY
def test_shared_draws_let_an_insider_move_a_segment_it_never_reaches(insider):
    """Why keyed draws exist: the quiet line shares no link with the insider,
    yet under shared draws it differs from its twin at almost every instant."""
    attacked, _ = field(insider, draws="shared")
    twin, _ = field(None, draws="shared")
    assert differing(attacked, twin, QUIET) > 0


def test_under_keyed_draws_a_selective_forwarder_moves_its_own_segment_only_through_fading():
    """What keyed draws leave: a data-only insider does move the routers it
    withholds from, through the router itself. Every frame heard feeds the
    link-quality EWMA that clamps an OGM's TQ, so withheld data changes how
    that average is sampled. With fading off every sample is the same and the
    twin is exact again."""
    attacked, _ = field(Insider.selective_forwarding(), draws="keyed")
    twin, _ = field(None, draws="keyed")
    assert differing(attacked, twin, NAMES) > 0

    still = FreeSpacePathLoss(tx_power_dbm=20.0, noise_sigma_db=0.0)
    attacked, _ = field(Insider.selective_forwarding(), draws="keyed", radio=still)
    twin, _ = field(None, draws="keyed", radio=still)
    assert differing(attacked, twin, NAMES) == 0


def test_keyed_draws_repeat_for_a_seed_and_move_with_it():
    def run(seed: int) -> tuple[object, object]:
        sim, flow = field(None, draws="keyed", seed=seed)
        _ = sim.run(until_s=END_S)
        return routing_state(sim, NAMES + QUIET), flow.received

    assert run(1) == run(1)
    assert run(1) != run(2)


def test_draws_default_to_shared_and_refuse_anything_else():
    assert DRAWS == ("shared", "keyed")
    with pytest.raises(ValueError):
        field(None, draws="per-link")
