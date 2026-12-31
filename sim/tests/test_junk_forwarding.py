"""An insider that relays the header of data and swaps or strips its payload
(design 46 §4.2, §7.4).

Every case is an `hq — relay — team` chain over a perfect wire, so only what
the relay does can lose a packet."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from wayfinder_sim import forge
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.insider import Insider
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.topology import path

ATTACK_AT_S = 20.0
END_S = 40.0
TRAILER_LEN = 24

both_forms = pytest.mark.parametrize("strip", [False, True], ids=["swap", "strip"])


def chain(insider: Insider | None, *, signed: bool = True, track: bool = True):
    """Stream team→hq across the attack. Returns the simulation, the flow and
    a tap on everything sent."""
    nodes = [
        Node(n, credential=Credential() if signed else None, track_data=track)
        for n in ("hq", "relay", "team")
    ]
    mesh = Mesh(mesh_id=1, root_seed=bytes([7]) * 32) if signed else None
    links = path(["hq", "relay", "team"], PerfectWire())
    sim = Simulation(nodes, links, seed=0, mesh=mesh)
    tap = sim.wiretap(next(link.name for link in links if "hq" in link.endpoints))
    flow = sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=29.0)
    if insider is not None:
        sim.misbehave("relay", insider, at_s=ATTACK_AT_S)
    sim.run(until_s=END_S)
    return sim, flow, tap


def ratio(sim: Simulation) -> float:
    ((_, _, value, _),) = sim.driver("team").delivery_ratios()
    return value


def test_the_forged_trailer_is_the_one_the_router_writes():
    """What the attack stands on: a tag made here is the tag a genuine relay
    makes, or the next hop would refuse the junk for the wrong reason."""
    sim, _, tap = chain(None)
    frame = tap.of_type(forge.PACKET_UNICAST_TRACKED)[-1].raw
    body, trailer = frame[14:-TRAILER_LEN], frame[-TRAILER_LEN:]
    relay, hq = sim.keypair("relay"), sim.keypair("hq")
    assert relay is not None and hq is not None
    counter = int.from_bytes(trailer[:8], "big")
    key = forge.pairwise_key(relay, hq.x_pubkey)
    assert key == forge.pairwise_key(hq, relay.x_pubkey)
    assert forge.directed_trailer(key, counter, sim.mac("relay"), body) == trailer


@both_forms
def test_the_next_hop_takes_junk_and_the_source_reads_it_as_lost(strip):
    sim, flow, tap = chain(Insider.junk_forwarding(strip=strip))
    assert flow.delivery_ratio(10.0, ATTACK_AT_S - 0.5) == 1.0
    assert flow.delivery_ratio(ATTACK_AT_S + 0.5, END_S) == 0.0
    assert sim.insider_junked("relay") > 0
    assert sim.insider_drops("relay") == 0
    # Every frame still went out, and HQ's router handed its host the junk: it
    # was the end-to-end tag that failed, not the hop's.
    sent = [seq for seq, t in flow.sent if t < END_S - 1.0]
    assert len(tap.of_type(forge.PACKET_UNICAST_TRACKED)) >= len(sent)
    junk = list(iter(lambda: sim.poll_local("hq"), None))
    assert len(junk) >= sim.insider_junked("relay") - 1
    assert {bytes(p) for p in junk} == {b"" if strip else bytes(len(junk[0]))}
    assert ratio(sim) < 0.1


@both_forms
def test_on_an_open_mesh_junk_reads_as_delivered(strip):
    """With no keys there is no end-to-end tag to fail (design 46 §4.2)."""
    sim, flow, _ = chain(Insider.junk_forwarding(strip=strip), signed=False)
    assert flow.delivery_ratio(ATTACK_AT_S + 0.5, END_S) == 0.0
    assert ratio(sim) > 0.9


def test_junk_replaces_untracked_data_too():
    sim, flow, _ = chain(Insider.junk_forwarding(), track=False)
    assert flow.delivery_ratio(ATTACK_AT_S + 0.5, END_S) == 0.0
    assert sim.insider_junked("relay") > 0


def test_an_honest_relay_junks_nothing():
    sim, flow, _ = chain(None)
    assert flow.delivery_ratio(ATTACK_AT_S + 0.5, END_S) == 1.0
    assert sim.insider_junked("relay") == 0


def test_junk_counts_as_lost_to_an_answer_key():
    assert Insider.junk_forwarding().unicast_loss() == 1.0


@pytest.mark.parametrize("signed", [True, False], ids=["signed", "open"])
def test_control_traffic_and_short_frames_are_left_alone(signed):
    insider = Insider.junk_forwarding()
    trailer = TRAILER_LEN if signed else 0
    link = bytes(12) + forge.BATMAN_ETHERTYPE.to_bytes(2, "big")
    for body in (
        b"",
        bytes([forge.PACKET_OGM]) + bytes(80),
        bytes([forge.PACKET_DELIVERY_REPORT]) + bytes(80),
        bytes([forge.PACKET_UNICAST_TRACKED]) + bytes(20),
    ):
        assert insider.junk_body(link + body, trailer) is None
    data = bytes([forge.PACKET_UNICAST_TRACKED]) + b"\1" * 30 + b"payload"
    assert insider.junk_body(link + data + bytes(trailer), trailer) == (
        data[:31] + bytes(7)
    )


def test_on_the_field_grid_junk_is_flagged_like_a_drop():
    from delivery_reports import JUNK_ARMS, junk_attack

    results = junk_attack((0, 2))
    assert [(r.arm, r.seed) for r in results] == [
        (arm, seed) for arm in JUNK_ARMS for seed in (0, 2)
    ]
    for r in results:
        # Seed 0 goes back to the captured relay (`wf-7rb2`), so how much it
        # delivers is not pinned. On seed 2 the other relay stays good.
        if r.seed == 2:
            assert r.delivered > 0.8
        assert r.flagged_after_s is not None and 0.0 < r.flagged_after_s < 20.0
        # The source tries `n22` instead (design 71), whose own route also
        # crosses the captured relay at times.
        assert r.other_alarms <= {"n22"}
        assert not r.unexplained
