"""Small meshes joined by Linux gateways: IP forwarding between them, and a
standby taking over."""

from __future__ import annotations

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.gateway import Gateway, JoinedMeshes
from wayfinder_sim.link import Link
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation

FAST = (200, 1000)
MESHES = {"air": ("a1", "a2", "g1.air", "g2.air"), "sea": ("s1", "g1.sea", "g2.sea")}
G1 = Gateway("g1", {"air": "g1.air", "sea": "g1.sea"})
G2 = Gateway("g2", {"air": "g2.air", "sea": "g2.sea"})


def _simulation() -> Simulation:
    return Simulation(
        [
            Node(n, mobility=Static(Vec3()), trickle=FAST)
            for members in MESHES.values()
            for n in members
        ],
        [Link(members, PerfectWire(), name=m) for m, members in MESHES.items()],
        timing="arrival",
    )


def _joined(*gateways: Gateway, **kwargs) -> tuple[Simulation, JoinedMeshes]:
    sim = _simulation()
    return sim, JoinedMeshes(sim, MESHES, gateways or (G1, G2), **kwargs)


def test_packets_cross_between_meshes_both_ways():
    sim, joined = _joined()
    up = joined.stream("s1", "a1", rate_hz=2, start_s=5, duration_s=10)
    down = joined.stream("a1", "s1", rate_hz=2, start_s=5, duration_s=10)
    sim.run(until_s=20)
    assert up.delivery_ratio() == down.delivery_ratio() == 1.0
    assert len(up.sent) == 20
    assert [h.sender for h in up.hops(0)] == ["s1", "g1.air"]


def test_the_meshes_themselves_stay_apart():
    sim, joined = _joined()
    joined.stream("s1", "a1", rate_hz=2, start_s=5, duration_s=10)
    sim.run(until_s=20)
    assert not sim.has_route("s1", "a1")


def test_a_packet_inside_one_mesh_does_not_touch_a_gateway():
    sim, joined = _joined()
    flow = joined.stream("a1", "a2", rate_hz=2, start_s=5, duration_s=10)
    sim.run(until_s=20)
    assert flow.delivery_ratio() == 1.0
    assert {h.sender for seq, _ in flow.sent for h in flow.hops(seq)} == {"a1"}


def test_one_mesh_alone_needs_no_gateway():
    sim = _simulation()
    alone = JoinedMeshes(sim, {"air": ("a1", "a2")}, ())
    flow = alone.stream("a1", "a2", rate_hz=2, start_s=5, duration_s=5)
    sim.run(until_s=12)
    assert flow.delivery_ratio() == 1.0
    assert alone.active is None


def test_the_standby_takes_over_after_the_takeover_time():
    sim, joined = _joined(takeover_s=3.0)
    flow = joined.stream("s1", "a1", rate_hz=10, start_s=5, duration_s=30)
    joined.fail_gateway("g1", at_s=15.0)
    sim.run(until_s=40)
    assert flow.delivery_ratio(5, 14.9) == 1.0
    assert flow.delivery_ratio(15.0, 17.9) == 0.0
    assert flow.delivery_ratio(18.2, 34) == 1.0
    assert joined.active == "g2"


def test_with_one_gateway_nothing_crosses_after_it_dies():
    sim, joined = _joined(G1)
    flow = joined.stream("s1", "a1", rate_hz=10, start_s=5, duration_s=30)
    joined.fail_gateway("g1", at_s=15.0)
    sim.run(until_s=40)
    assert flow.delivery_ratio(15.0) == 0.0
    assert joined.active is None


def test_a_gateway_that_comes_back_waits_its_turn():
    sim, joined = _joined(takeover_s=3.0)
    joined.fail_gateway("g1", at_s=5.0, recover_s=20.0)
    sim.run(until_s=30)
    assert joined.active == "g2"
    joined.fail_gateway("g2", at_s=31.0)
    sim.run(until_s=40)
    assert joined.active == "g1"


def test_losing_one_radio_moves_the_whole_gateway():
    sim, joined = _joined(takeover_s=3.0)
    sim.fail_node("g1.sea", at_s=5.0)
    sim.run(until_s=10)
    assert joined.active == "g2"


def test_a_brief_restart_does_not_move_it():
    sim, joined = _joined(takeover_s=3.0)
    joined.fail_gateway("g1", at_s=5.0, recover_s=6.0)
    sim.run(until_s=15)
    assert joined.active == "g1"


def test_a_packet_is_as_big_as_its_headers_and_payload():
    small, big = (_bytes_sent(payload_bytes=n) for n in (20, 120))
    assert big - small == 100


def _bytes_sent(payload_bytes: int) -> int:
    """How many bytes `a1`'s only packet to `a2` puts on the air."""
    sim, joined = _joined()
    sizes: list[int] = []

    def hook(_link: str, frame: bytes) -> bool:
        if b"wfFLOW" in frame:
            sizes.append(len(frame))
        return False

    sim.on_frame("a2", hook)
    joined.stream(
        "a1", "a2", rate_hz=1, start_s=5, duration_s=1, payload_bytes=payload_bytes
    )
    sim.run(until_s=8)
    return sizes[0]


def test_other_local_payloads_still_reach_the_inbox():
    sim, _ = _joined()
    sim.send("a1", "a2", b"hello", at_s=5.0)
    sim.run(until_s=6)
    assert sim.poll_local("a2") == b"hello"


@pytest.mark.parametrize(
    ("meshes", "gateways", "message"),
    [
        (MESHES, (), "at least one gateway"),
        (MESHES, (Gateway("g", {"air": "g1.air"}),), "every mesh"),
        (MESHES, (Gateway("g", {"air": "g1.air", "sea": "s9"}),), "s9"),
        ({"air": ("a1",), "sea": ("a1",)}, (G1,), "two meshes"),
    ],
)
def test_a_layout_that_cannot_work_is_refused(meshes, gateways, message):
    sim, _ = _joined()
    with pytest.raises(ValueError, match=message):
        JoinedMeshes(sim, meshes, gateways)


def test_a_stream_starts_and_ends_at_a_host_not_a_gateway():
    _, joined = _joined()
    with pytest.raises(ValueError, match=r"g1\.air"):
        joined.stream("g1.air", "a1", rate_hz=1, start_s=0, duration_s=1)
    with pytest.raises(ValueError, match="at least"):
        joined.stream("s1", "a1", rate_hz=1, start_s=0, duration_s=1, payload_bytes=3)
