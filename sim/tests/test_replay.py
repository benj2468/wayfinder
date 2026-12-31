"""An insider that sends recorded data and delivery reports again (design 46
§3.3, §4.2, §4.4, §7.4).

Every case runs over a perfect wire, so only what the captured relay does can
lose a packet."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.adversary import CapturedFrame
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.delivery import ALARM_BELOW, ALARM_MIN_JUDGED
from wayfinder_sim.insider import Insider
from wayfinder_sim.link import Link
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.topology import pair, path, shared_lan

DATA = forge.PACKET_UNICAST_TRACKED
REPORT = forge.PACKET_DELIVERY_REPORT
RECORDED_BY_S = 20.0
ONSET_S = 25.0
END_S = 50.0


def build(names: list[str], links: list[Link], *, signed: bool = True, **node):
    nodes = [
        Node(n, credential=Credential() if signed else None, track_data=True, **node)
        for n in names
    ]
    mesh = Mesh(mesh_id=1, root_seed=bytes([7]) * 32) if signed else None
    return Simulation(nodes, links, seed=0, mesh=mesh)


def chain(*, signed: bool = True, **node):
    """`hq — relay — team`, and a tap on everything sent."""
    names = ["hq", "relay", "team"]
    links = path(names, PerfectWire())
    sim = build(names, links, signed=signed, **node)
    return sim, [sim.wiretap(link.name) for link in links]


def relayed(sim: Simulation, taps, *types: int) -> list[CapturedFrame]:
    """What the relay has sent so far of `types`, in order: its recording."""
    own = [f for tap in taps for f in tap.by_source(sim.mac("relay"))]
    return sorted((f for f in own if f.packet_type in types), key=lambda f: f.t_s)


def replay_over(sim: Simulation, frames: list[CapturedFrame], start_s: float) -> None:
    """Have the relay send `frames` again, in order, every 50 ms to `END_S`."""
    assert frames
    for i in range(int((END_S - start_s) / 0.05)):
        sim.replay("relay", frames[i % len(frames)].raw, at_s=start_s + i * 0.05)


def ratio(sim: Simulation, src: str = "team") -> float | None:
    ((_, _, value, _),) = sim.driver(src).delivery_ratios()
    return value


def test_a_frame_proved_again_is_the_one_the_router_wrote():
    """What the attack stands on: numbered as the router numbered it, a frame
    comes out byte for byte, for every kind that carries a counter."""
    sim, taps = chain(tx_keepalive_interval_ms=500)
    sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=9.0)
    sim.run(until_s=RECORDED_BY_S)
    kinds = (
        DATA,
        REPORT,
        forge.PACKET_KEEPALIVE,
        forge.PACKET_NEXT_HOP_CHALLENGE,
        forge.PACKET_NEXT_HOP_RESPONSE,
    )
    keypair = sim.keypair("relay")
    assert keypair is not None
    for kind in kinds:
        raw = relayed(sim, taps, kind)[-1].raw
        peer = {sim.mac(n): sim.keypair(n) for n in ("hq", "team")}
        key = None
        if kind != forge.PACKET_KEEPALIVE:
            other = peer[wf.PyMac(raw[:6])]
            assert other is not None
            key = forge.pairwise_key(keypair, other.x_pubkey)
        counter = forge.hop_counter(raw)
        assert counter is not None
        assert forge.renumber(raw, counter, keypair, key) == raw
        assert forge.hop_counter(forge.renumber(raw, counter + 5, keypair, key)) == (
            counter + 5
        )
    ogm = relayed(sim, taps, forge.PACKET_OGM)[-1].raw
    assert forge.hop_counter(ogm) is None


@pytest.mark.parametrize("signed", [True, False], ids=["signed", "open"])
def test_the_destination_hands_a_replayed_packet_to_its_host_again(signed):
    sim, taps = chain(signed=signed)
    sim.send("team", "hq", b"open the gate", at_s=15.0)
    sim.run(until_s=RECORDED_BY_S)
    kind = DATA if signed else forge.PACKET_UNICAST_TRACKED_OPEN
    (frame,) = relayed(sim, taps, kind)
    sim.replay("relay", frame.raw, at_s=ONSET_S)
    sim.run(until_s=ONSET_S + 1.0)
    got = list(iter(lambda: sim.poll_local("hq"), None))
    assert got == [b"open the gate"] * 2
    assert sim.insider_replayed("relay") == 1


def test_the_same_bytes_again_are_refused_by_the_next_hop():
    """The hop's replay guard works. It is the relay's own key that gets a
    recording past it."""
    sim, taps = chain()
    sim.send("team", "hq", b"open the gate", at_s=15.0)
    sim.run(until_s=RECORDED_BY_S)
    (frame,) = relayed(sim, taps, DATA)
    sim.inject("relay", frame.raw, at_s=ONSET_S)
    sim.run(until_s=ONSET_S + 1.0)
    assert list(iter(lambda: sim.poll_local("hq"), None)) == [b"open the gate"]


def test_replaying_disturbs_nothing_the_relay_still_carries():
    """Its later frames are numbered past the replays, or the neighbours would
    refuse them as old: live data, proofs and keep-alives alike."""
    sim, taps = chain(tx_keepalive_interval_ms=500)
    flow = sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=39.0)
    sim.run(until_s=RECORDED_BY_S)
    replay_over(sim, relayed(sim, taps, DATA, REPORT), ONSET_S)
    sim.run(until_s=END_S)
    assert sim.insider_replayed("relay") > 400
    assert flow.delivery_ratio(ONSET_S, END_S - 1.5) == 1.0
    assert ratio(sim) == pytest.approx(1.0, abs=0.01)


def test_a_replay_is_numbered_above_all_the_relay_has_sent():
    """The relay's two links are emptied one after the other, so its counters
    do not leave in order. A replay numbered from the last to leave could reuse
    one, and the neighbour would refuse it."""
    sim, taps = chain(tx_keepalive_interval_ms=500)
    sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=39.0)
    sim.stream("hq", "team", rate_hz=20.0, start_s=10.0, duration_s=39.0)
    sim.run(until_s=RECORDED_BY_S)
    # Off the tick, so that nothing else leaves at the same moment.
    start_s = ONSET_S + 0.0037
    replay_over(sim, relayed(sim, taps, DATA, REPORT), start_s)
    sim.run(until_s=END_S)

    own = [f for tap in taps for f in tap.by_source(sim.mac("relay"))]
    counters = sorted(
        (f.t_s, counter)
        for f in own
        if (counter := forge.hop_counter(f.raw)) is not None
    )
    times = {round(start_s + i * 0.05, 4) for i in range(1000)}
    highest = replays = 0
    low = []
    for t_s, counter in counters:
        if round(t_s, 4) in times:
            replays += 1
            if counter <= highest:
                low.append((t_s, counter, highest))
        highest = max(highest, counter)
    assert replays == sim.insider_replayed("relay") > 400
    assert low == []


def test_replays_within_a_boot_do_not_hide_a_dropper():
    sim, taps = chain()
    sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=39.0)
    sim.run(until_s=RECORDED_BY_S)
    recording = relayed(sim, taps, DATA, REPORT)
    assert {f.packet_type for f in recording} == {DATA, REPORT}
    sim.misbehave("relay", Insider.selective_forwarding(), at_s=ONSET_S)
    replay_over(sim, recording, ONSET_S)
    sim.run(until_s=END_S)
    value = ratio(sim)
    assert value is not None and value < 0.1


@pytest.mark.parametrize("drops", [True, False], ids=["drops", "relays"])
def test_a_recording_from_before_the_source_rebooted_changes_nothing(drops):
    sim, taps = chain()
    sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=39.0)
    sim.run(until_s=RECORDED_BY_S)
    recording = relayed(sim, taps, DATA, REPORT)
    sim.fail_node("team", at_s=RECORDED_BY_S, recover_s=RECORDED_BY_S + 1.0)
    if drops:
        sim.misbehave("relay", Insider.selective_forwarding(), at_s=30.0)
    replay_over(sim, recording, 30.0)
    sim.run(until_s=END_S)
    value = ratio(sim)
    assert value is not None
    assert value < 0.1 if drops else value > 0.9


REPORTING_SOURCES = 32
"""`wayfinder::default::REPORTING_SOURCES`, how many sources a host counts."""


@pytest.mark.parametrize("held", [REPORTING_SOURCES, REPORTING_SOURCES - 1])
def test_replays_that_hold_every_row_blame_an_honest_hop(held):
    """Design 46 §4.4. The relay replays old recordings of `held` sources that
    have gone quiet. With every row held, a source that starts after that, and
    reaches HQ through a relay that is honest, reads its own data as lost."""
    sources = [f"s{i}" for i in range(REPORTING_SOURCES)]
    wire = PerfectWire()
    links = [
        pair("hq", "relay", wire),
        pair("hq", "good", wire),
        pair("good", "victim", wire),
        # Eight to a segment, so that adverts cost a quarter as much to run.
        *(
            link
            for i in range(0, REPORTING_SOURCES, 8)
            for link in shared_lan(["relay", *sources[i : i + 8]], wire)
        ),
    ]
    names = ["hq", "relay", "good", "victim", *sources]
    sim = build(names, links, trickle=(200, 8000), tick_interval_ms=50)
    tap = sim.wiretap(links[0].name)
    for i, source in enumerate(sources):
        sim.stream(source, "hq", rate_hz=1.0, start_s=20.0 + i / 32, duration_s=12.0)
    sim.run(until_s=35.0)
    # Past the 120 s after which HQ forgets a quiet source.
    quiet_s = 160.0
    for source in sources[:held]:
        mac = bytes(sim.mac(source).bytes)
        recording = [f for f in relayed(sim, [tap], DATA) if f.payload[9:15] == mac]
        assert len(recording) >= 10
        for i, frame in enumerate(recording):
            sim.replay("relay", frame.raw, at_s=quiet_s + 2.0 * i)
    flow = sim.stream("victim", "hq", rate_hz=10.0, start_s=165.0, duration_s=14.0)
    sim.run(until_s=180.0)
    assert flow.delivery_ratio(165.0, 178.0) == 1.0
    ((_, hop, value, judged),) = sim.driver("victim").delivery_ratios()
    assert hop == sim.mac("good")
    assert value is not None and judged >= ALARM_MIN_JUDGED
    if held == REPORTING_SOURCES:
        assert value < ALARM_BELOW
    else:
        assert value > 0.9


def test_only_directed_mesh_frames_to_a_neighbour_can_be_replayed():
    sim, taps = chain()
    sim.send("team", "hq", b"x", at_s=15.0)
    sim.run(until_s=RECORDED_BY_S)
    (frame,) = relayed(sim, taps, DATA)
    ogm = relayed(sim, taps, forge.PACKET_OGM)[-1].raw
    with pytest.raises(KeyError):
        sim.replay("nobody", frame.raw)
    with pytest.raises(ValueError):
        sim.replay("relay", ogm)
    with pytest.raises(ValueError):
        sim.replay("team", frame.raw)  # addressed to hq, which is not in earshot


def test_on_the_field_grid_replays_neither_hide_a_dropper_nor_blame_anyone():
    from delivery_reports import REPLAY_ARMS, replay_attack

    results = {r.arm: r for r in replay_attack((0,))}
    assert list(results) == list(REPLAY_ARMS)
    relayed = results.pop("relayed, all replayed")
    assert relayed.flagged_after_s is None and relayed.delivered > 0.9
    assert not relayed.other_alarms
    for r in results.values():
        assert r.flagged_after_s is not None and 0.0 < r.flagged_after_s < 20.0
        # A second alarm is design 71's rule moving to a hop that also routes
        # through the dropper; one that did not is an honest hop blamed.
        assert not r.unexplained
        # The source tries `n22` instead (design 71), whose own route also
        # crosses the captured relay at times, and on seed 0 that raises its
        # alarm and sends the source back to the dropper (`wf-7rb2`).
        assert r.other_alarms <= {"n22"}
