"""A captured node that misbehaves at forwarding (`wayfinder_sim.insider`).

Every case is an `hq — relay — team` chain over a perfect wire, authenticated
unless it says otherwise, so only what the relay does can lose a packet."""

from __future__ import annotations

from random import Random

import pytest

pytest.importorskip("simpy")

from wayfinder_sim import forge
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.insider import DATA_PACKET_TYPES, Insider, ReportDropper
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.topology import path

ATTACK_AT_S = 20.0
END_S = 40.0


def chain(
    insider: Insider | None,
    seed: int = 0,
    authenticated: bool = True,
    track_data: bool = False,
):
    """Converge the chain, stream team→hq across the attack, and return the
    simulation and the flow."""
    mesh = Mesh(mesh_id=1, root_seed=bytes([7]) * 32) if authenticated else None
    credential = Credential() if authenticated else None
    nodes = [
        Node(n, credential=credential, track_data=track_data)
        for n in ("hq", "relay", "team")
    ]
    sim = Simulation(
        nodes, path(["hq", "relay", "team"], PerfectWire()), seed=seed, mesh=mesh
    )
    flow = sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=29.0)
    if insider is not None:
        sim.misbehave("relay", insider, at_s=ATTACK_AT_S)
    sim.run(until_s=END_S)
    return sim, flow


def after_attack(flow) -> float:
    return flow.delivery_ratio(ATTACK_AT_S + 0.5, END_S)


def test_an_honest_relay_delivers_everything():
    sim, flow = chain(None)
    assert after_attack(flow) == 1.0
    assert sim.insider_drops("relay") == 0


def test_selective_forwarding_drops_data_while_the_route_looks_perfect():
    honest, _ = chain(None)
    sim, flow = chain(Insider.selective_forwarding())
    assert flow.delivery_ratio(10.0, ATTACK_AT_S - 0.5) == 1.0
    assert after_attack(flow) == 0.0
    assert sim.insider_drops("relay") > 0
    assert sim.route_path("team", "hq") == ("team", "relay", "hq")
    assert sim.tq_to("team", "hq") == honest.tq_to("team", "hq")


def test_a_grayhole_drops_about_its_share_and_repeats_for_a_seed():
    _, flow = chain(Insider.grayhole(0.5), seed=3)
    _, again = chain(Insider.grayhole(0.5), seed=3)
    assert 0.35 < after_attack(flow) < 0.65
    assert flow.received == again.received


def test_a_blackhole_forwards_nothing_so_the_route_through_it_ages_out():
    sim, flow = chain(Insider.blackhole())
    assert after_attack(flow) == 0.0
    assert not sim.has_route("team", "hq")


@pytest.mark.parametrize("fraction", [-0.1, 1.1])
def test_a_drop_fraction_outside_zero_to_one_is_refused(fraction):
    with pytest.raises(ValueError):
        Insider.grayhole(fraction)


DELAY_MS = 300.0


def latencies(flow, start_s: float, end_s: float) -> list[float]:
    return [
        flow.received[seq] - t
        for seq, t in flow.sent
        if seq in flow.received and start_s <= t <= end_s
    ]


# A second and more short of the end: later packets are still held when it stops.
SETTLED_S = END_S - 1.5


@pytest.mark.parametrize("packet_types", [DATA_PACKET_TYPES, None], ids=["data", "all"])
def test_a_delaying_relay_delivers_late_while_the_route_looks_perfect(packet_types):
    honest, _ = chain(None)
    sim, flow = chain(Insider.delaying(DELAY_MS, packet_types))
    assert max(latencies(flow, 10.0, ATTACK_AT_S - 0.5)) < DELAY_MS / 1000.0
    assert min(latencies(flow, ATTACK_AT_S, SETTLED_S)) >= DELAY_MS / 1000.0
    assert sim.insider_delays("relay") > 0
    assert sim.insider_drops("relay") == 0
    assert sim.route_path("team", "hq") == ("team", "relay", "hq")
    assert sim.tq_to("team", "hq") == honest.tq_to("team", "hq")


def test_holding_everything_keeps_the_order_so_nothing_is_lost():
    _, flow = chain(Insider.delaying(DELAY_MS, None))
    assert flow.delivery_ratio(ATTACK_AT_S, SETTLED_S) == 1.0


@pytest.mark.parametrize("delay_ms", [DELAY_MS, 1000.0])
def test_holding_data_alone_loses_nothing_that_newer_control_traffic_overtakes(
    delay_ms,
):
    """Data overtaken by the relay's own control traffic arrives behind a newer
    replay counter. The next hop's replay window admits it for at least a second,
    so a delay up to that costs an authenticated mesh no more than an open one
    (#127)."""
    settled_s = END_S - delay_ms / 1000.0 - 1.2
    sim, flow = chain(Insider.delaying(delay_ms))
    assert flow.delivery_ratio(ATTACK_AT_S, settled_s) == 1.0
    assert sim.insider_delays("relay") > 0
    assert sim.insider_drops("relay") == 0
    open_sim, open_flow = chain(Insider.delaying(delay_ms), authenticated=False)
    assert open_sim.insider_delays("relay") > 0
    assert open_flow.delivery_ratio(ATTACK_AT_S, settled_s) == 1.0


def test_data_held_long_after_being_overtaken_is_refused():
    """The window's time bound: data held for five seconds while the relay's
    control traffic passed it is too old to accept. The open mesh, with no
    replay guard, takes all of it (design 32)."""
    delay_ms = 5000.0
    settled_s = END_S - delay_ms / 1000.0 - 1.2
    _, flow = chain(Insider.delaying(delay_ms))
    assert flow.delivery_ratio(ATTACK_AT_S, settled_s) == 0.0
    _, open_flow = chain(Insider.delaying(delay_ms), authenticated=False)
    assert open_flow.delivery_ratio(ATTACK_AT_S, settled_s) == 1.0


def test_a_frame_held_across_a_reboot_is_lost():
    mesh = Mesh(mesh_id=1, root_seed=bytes([7]) * 32)
    nodes = [Node(n, credential=Credential()) for n in ("hq", "relay", "team")]
    sim = Simulation(nodes, path(["hq", "relay", "team"], PerfectWire()), mesh=mesh)
    flow = sim.stream("team", "hq", rate_hz=20.0, start_s=10.0, duration_s=5.0)
    # Held far longer than the stream, with the relay rebooting in between.
    sim.misbehave("relay", Insider.delaying(20_000.0), at_s=9.0)
    sim.fail_node("relay", at_s=16.0, recover_s=17.0)
    sim.run(until_s=40.0)
    assert sim.insider_delays("relay") > 0
    assert flow.delivery_ratio() == 0.0


@pytest.mark.parametrize("delay_ms", [0.0, -1.0, float("nan"), float("inf")])
def test_a_delay_that_is_not_a_positive_time_is_refused(delay_ms):
    with pytest.raises(ValueError):
        Insider.delaying(delay_ms)


def link_frame(packet_type: int | None, protocol: int = forge.BATMAN_ETHERTYPE):
    """A link header of `protocol`, then the packet-type byte if there is one."""
    header = bytes(12) + protocol.to_bytes(2, "big")
    return header if packet_type is None else header + bytes([packet_type])


@pytest.mark.parametrize(
    "frame",
    [
        link_frame(forge.PACKET_UNICAST, protocol=0x0800),
        link_frame(None),
        link_frame(forge.PACKET_OGM),
    ],
    ids=["not-batman", "header-only", "control"],
)
def test_selective_forwarding_passes_what_is_not_batman_data(frame):
    assert not Insider.selective_forwarding().drops(frame, Random(0))


@pytest.mark.parametrize("packet_type", [forge.PACKET_OGM, forge.PACKET_UNICAST])
def test_the_drop_fraction_bounds_are_accepted_and_absolute(packet_type):
    frame = link_frame(packet_type)
    rng = Random(0)
    assert not any(Insider(None, 0.0).drops(frame, rng) for _ in range(100))
    assert all(Insider(None, 1.0).drops(frame, rng) for _ in range(100))


def test_misbehaving_an_unknown_node_is_refused():
    sim = Simulation([Node("a")], [])
    with pytest.raises(KeyError):
        sim.misbehave("nobody", Insider.blackhole())


def test_delaying_holds_data_only_unless_told_otherwise():
    data, control = link_frame(forge.PACKET_UNICAST), link_frame(forge.PACKET_OGM)
    rng = Random(0)
    insider = Insider.delaying(DELAY_MS)
    assert insider.holds_ms(data) == DELAY_MS
    assert insider.holds_ms(control) == 0.0
    assert not insider.drops(data, rng)
    everything = Insider.delaying(DELAY_MS, packet_types=None)
    assert everything.holds_ms(control) == DELAY_MS
    assert Insider.selective_forwarding().holds_ms(data) == 0.0


@pytest.mark.parametrize(
    ("insider", "loss"),
    [
        (Insider.selective_forwarding(), 1.0),
        (Insider.blackhole(), 1.0),
        (Insider.grayhole(0.3), 0.3),
        (Insider(frozenset({forge.PACKET_OGM})), 0.0),
        (Insider.delaying(DELAY_MS), 0.0),
    ],
    ids=["selective", "blackhole", "grayhole", "control-only", "delaying"],
)
def test_unicast_loss_is_the_share_of_directed_data_withheld(insider, loss):
    assert insider.unicast_loss() == pytest.approx(loss)


def test_the_insider_in_force_follows_its_onset():
    sim = Simulation([Node(n) for n in ("a", "b")], [])
    grayhole = Insider.grayhole(0.5)
    sim.misbehave("b", grayhole, at_s=2.0)
    sim.misbehave("b", Insider.blackhole(), at_s=4.0)
    sim.run(until_s=1.0)
    assert sim.insider("b") is None
    sim.run(until_s=3.0)
    assert sim.insider("b") == grayhole
    sim.run(until_s=5.0)
    assert sim.insider("b") == Insider.blackhole()
    assert sim.insider("a") is None
    with pytest.raises(KeyError):
        sim.insider("nobody")


A, B, C = (bytes([n]) * 6 for n in (0xA, 0xB, 0xC))


def tracked(seqno: int, src: bytes = A, dest: bytes = B, *, report: bool = False):
    """The start of a tracked data frame from `src`, or of the report `dest`
    sends back for its frames up to `seqno`."""
    kind = forge.PACKET_DELIVERY_REPORT if report else forge.PACKET_UNICAST_TRACKED
    ends = src + dest if report else dest + src
    return link_frame(kind) + bytes(2) + ends + bytes(4) + seqno.to_bytes(4, "big")


def test_a_report_dropper_passes_reports_only_for_the_flow_it_carries():
    dropper = ReportDropper()
    rng = Random(0)
    assert dropper.drops(tracked(1, report=True), rng)
    assert not dropper.drops(tracked(2), rng)
    assert not dropper.drops(tracked(3, report=True), rng)
    # Another source's flow, and the opposite direction of this one.
    assert dropper.drops(tracked(3, src=C, report=True), rng)
    assert dropper.drops(tracked(3, src=B, dest=A, report=True), rng)
    # A report covers 64 frames: from here it says nothing of what was carried.
    assert not dropper.drops(tracked(65, report=True), rng)
    assert dropper.drops(tracked(66, report=True), rng)


def test_a_waiting_dropper_passes_reports_after_enough_frames_in_a_row():
    dropper = ReportDropper(wait_frames=3)
    rng = Random(0)
    # The second frame passes twice, as after a re-route: it is still one.
    for seqno in (1, 2, 2):
        assert not dropper.drops(tracked(seqno), rng)
        assert dropper.drops(tracked(seqno, report=True), rng)
    dropper.drops(tracked(3), rng)
    assert not dropper.drops(tracked(3, report=True), rng)
    # The flow went elsewhere and came back: it waits again.
    dropper.drops(tracked(30), rng)
    assert dropper.drops(tracked(30, report=True), rng)


def test_a_dropper_by_number_loses_the_same_share_of_every_eight():
    dropper = ReportDropper(drop_fraction=3 / 8, by_number=True)
    lost = [dropper.drops(tracked(n), Random(0)) for n in range(64)]
    assert {sum(lost[at : at + 8]) for at in range(57)} == {3}
    assert dropper.unicast_loss() == 3 / 8


def test_a_dropper_by_number_needs_a_whole_number_of_eight():
    with pytest.raises(ValueError):
        ReportDropper(drop_fraction=0.3, by_number=True)


def test_a_report_dropper_passes_routing_and_short_frames():
    dropper = ReportDropper(drop_fraction=1.0)
    for frame in (
        link_frame(forge.PACKET_OGM),
        link_frame(None),
        tracked(1, report=True)[:-1],
    ):
        assert not dropper.drops(frame, Random(0))
    assert dropper.drops(tracked(1), Random(0))


def judged_ratio(sim) -> float:
    ((_, _, ratio, _),) = sim.driver("team").delivery_ratios()
    return ratio


@pytest.mark.parametrize("authenticated", [True, False], ids=["signed", "open"])
def test_reports_a_relay_withholds_make_delivered_data_read_as_lost(authenticated):
    never = ReportDropper(wait_frames=10_000)
    sim, flow = chain(never, authenticated=authenticated, track_data=True)
    assert after_attack(flow) == 1.0
    assert sim.insider_drops("relay") > 0
    assert judged_ratio(sim) < 0.1
    # One that waits a second and then passes them reads as a good hop.
    waits = ReportDropper(wait_frames=20)
    sim, flow = chain(waits, authenticated=authenticated, track_data=True)
    assert after_attack(flow) == 1.0
    assert sim.insider_drops("relay") > 0
    assert judged_ratio(sim) > 0.9


def test_two_radios_given_the_same_dropper_keep_separate_counts():
    dropper = ReportDropper()
    sim = Simulation([Node("a"), Node("b")], [])
    sim.misbehave("a", dropper)
    sim.misbehave("b", dropper)
    sim.run(until_s=1.0)
    sim.insider("a").drops(tracked(1), Random(0))
    assert not sim.insider("a").drops(tracked(1, report=True), Random(0))
    assert sim.insider("b").drops(tracked(1, report=True), Random(0))
