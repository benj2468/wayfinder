"""Scheduled node and link failures: the primitive a resilience study needs.

A failed node is powered off — it neither transmits nor receives — and a
recovered one *reboots*: its router comes back empty, the way a power-cycled
board loses everything it held in RAM.
"""

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import diamond, pair

FAST = (50, 500)


def _diamond_sim() -> Simulation:
    nodes = [Node(n, trickle=FAST) for n in ("a", "b", "c", "d")]
    return Simulation(nodes, diamond("a", "b", "c", "d", PerfectWire()), seed=0)


def test_failed_relay_is_routed_around():
    sim = _diamond_sim()
    sim.run(until_s=3.0)
    first = sim.route_via("a", "d")
    assert first in ("a-b", "a-c")
    relay = "b" if first == "a-b" else "c"

    sim.fail_node(relay, at_s=3.0)
    sim.run(until_s=40.0)

    other = "a-c" if relay == "b" else "a-b"
    assert sim.route_via("a", "d") == other


def test_failed_node_is_down_and_silent():
    nodes = [Node(n, trickle=FAST) for n in ("a", "b")]
    sim = Simulation(nodes, [pair("a", "b", PerfectWire())], seed=0)
    sim.fail_node("b", at_s=0.0)
    sim.run(until_s=5.0)

    assert not sim.is_up("b")
    assert sim.is_up("a")
    assert not sim.has_route("a", "b")
    # Nothing reached b's router either: it is off, not merely muted.
    assert not sim.has_route("b", "a")


def test_recovered_node_reboots_and_rejoins():
    nodes = [Node(n, trickle=FAST) for n in ("a", "b")]
    sim = Simulation(nodes, [pair("a", "b", PerfectWire())], seed=0)
    sim.run(until_s=3.0)
    assert sim.has_route("b", "a")

    sim.fail_node("b", at_s=3.0, recover_s=4.0)
    sim.run(until_s=4.01)
    assert sim.is_up("b")
    # A reboot, not a resume: the router it came back with knows nobody.
    assert not sim.has_route("b", "a")

    sim.run(until_s=8.0)
    assert sim.has_route("b", "a")
    assert sim.has_route("a", "b")


def test_failed_link_is_routed_around_and_restored():
    sim = _diamond_sim()
    sim.run(until_s=3.0)
    first = sim.route_via("a", "d")
    assert first is not None

    sim.fail_link(first, at_s=3.0, recover_s=60.0)
    sim.run(until_s=40.0)
    assert sim.route_via("a", "d") not in (None, first)
    assert not sim.is_link_up(first)

    sim.run(until_s=61.0)
    assert sim.is_link_up(first)


def test_fail_unknown_names_raise():
    sim = _diamond_sim()
    with pytest.raises(KeyError):
        sim.fail_node("zz", at_s=1.0)
    with pytest.raises(KeyError):
        sim.fail_link("zz", at_s=1.0)


def test_recover_before_fail_is_refused():
    sim = _diamond_sim()
    with pytest.raises(ValueError):
        sim.fail_node("b", at_s=5.0, recover_s=4.0)
    with pytest.raises(ValueError):
        sim.fail_link("a-b", at_s=5.0, recover_s=5.0)


def test_tx_counters_count_router_egress_and_stop_while_down():
    nodes = [Node(n, trickle=FAST) for n in ("a", "b")]
    sim = Simulation(nodes, [pair("a", "b", PerfectWire())], seed=0)
    sim.run(until_s=3.0)
    frames, octets = sim.tx_frames("a"), sim.tx_bytes("a")
    assert frames > 0
    assert octets > frames  # every frame carries more than one byte

    sim.fail_node("a", at_s=3.0)
    sim.run(until_s=6.0)
    assert sim.tx_frames("a") == frames
    assert sim.tx_frames("b") > 0


def test_next_hop_and_route_path_follow_the_originator_tables():
    nodes = [Node(n, trickle=FAST) for n in ("a", "b", "c")]
    from wayfinder_sim.topology import path

    sim = Simulation(nodes, path(["a", "b", "c"], PerfectWire()), seed=0)
    assert sim.next_hop("a", "c") is None
    assert sim.route_path("a", "c") is None
    sim.run(until_s=4.0)

    assert sim.next_hop("a", "c") == "b"
    assert sim.next_hop("a", "b") == "b"
    assert sim.route_path("a", "c") == ("a", "b", "c")
    assert sim.route_path("a", "a") == ("a",)


def test_two_links_may_not_share_a_name():
    """Radios, cuts, taps and jammer scopes are all keyed on a link's name, so
    two links called "a-b" would silently share all of them."""
    nodes = [Node(n, trickle=FAST) for n in ("a", "b")]
    with pytest.raises(ValueError):
        Simulation(
            nodes, [pair("a", "b", PerfectWire()), pair("a", "b", PerfectWire())]
        )


def test_overlapping_failure_windows_are_refused():
    sim = _diamond_sim()
    sim.fail_node("b", at_s=5.0, recover_s=10.0)
    with pytest.raises(ValueError):
        sim.fail_node("b", at_s=8.0, recover_s=12.0)
    sim.fail_link("a-c", at_s=5.0, recover_s=10.0)
    with pytest.raises(ValueError):
        sim.fail_link("a-c", at_s=9.0)
    sim.fail_node("b", at_s=10.0, recover_s=11.0)  # back to back is fine


def test_every_boot_seeds_a_new_nonce_session(monkeypatch):
    """Design 51 §4.4: the simulator seeds each router it builds, at the first
    boot and at every reboot, as a real node does from its RNG. Without it, a
    rebooted node would repeat its challenge nonces and the red-team case for
    wf-qnp6 would measure the bug, not the fix. So each build's entropy must
    be new: different from the node's earlier boots and from every other
    node's, and still a function of the run seed, so a run reproduces."""
    seeded: list[tuple[str, bytes]] = []
    derive = Simulation._session_entropy

    def recording(self, name, boot):
        entropy = derive(self, name, boot)
        seeded.append((name, entropy))
        return entropy

    monkeypatch.setattr(Simulation, "_session_entropy", recording)

    nodes = [Node(n, trickle=FAST) for n in ("a", "b")]
    sim = Simulation(nodes, [pair("a", "b", PerfectWire())], seed=0)
    first = sim._states["b"].driver
    assert first.nonce_session_seeded

    sim.fail_node("b", at_s=1.0, recover_s=2.0)
    sim.fail_node("b", at_s=3.0, recover_s=4.0)
    sim.run(until_s=4.5)
    rebooted = sim._states["b"].driver
    assert rebooted is not first
    assert rebooted.nonce_session_seeded

    # a once, b at boot 0 and after each of its two reboots.
    assert [name for name, _ in seeded] == ["a", "b", "b", "b"]
    entropies = [e for _, e in seeded]
    assert all(len(e) == 32 for e in entropies)
    assert len(set(entropies)) == len(entropies), "a boot reused a nonce session"

    # The same run seed reproduces the same sessions; another seed does not.
    assert derive(sim, "b", 1) == entropies[2]
    other = Simulation(
        [Node(n, trickle=FAST) for n in ("a", "b")],
        [pair("a", "b", PerfectWire())],
        seed=1,
    )
    assert derive(other, "b", 1) != entropies[2]
