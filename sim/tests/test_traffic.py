"""Application traffic: a steady stream of numbered packets and what became of
each — the measurement a failover number is made of."""

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.medium import LoRaPhy, Medium
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import diamond, pair, path
from wayfinder_sim.traffic import FATES, Flow, Hop, Outage, find_payload

FAST = (50, 500)


def _pair_sim() -> Simulation:
    nodes = [Node(n, trickle=FAST) for n in ("a", "b")]
    return Simulation(nodes, [pair("a", "b", PerfectWire())], seed=0)


def test_stream_on_a_converged_link_delivers_everything():
    sim = _pair_sim()
    flow = sim.stream("a", "b", rate_hz=10, start_s=2.0, duration_s=3.0)
    sim.run(until_s=6.0)

    assert len(flow.sent) == 30
    assert flow.delivery_ratio() == 1.0
    assert flow.outages() == []


def test_stream_payloads_do_not_reach_poll_local():
    sim = _pair_sim()
    sim.stream("a", "b", rate_hz=10, start_s=2.0, duration_s=1.0)
    sim.send("a", "b", b"hello", at_s=2.5)
    sim.run(until_s=4.0)

    assert sim.poll_local("b") == b"hello"
    assert sim.poll_local("b") is None


def test_stream_records_loss_while_the_destination_is_down():
    sim = _pair_sim()
    flow = sim.stream("a", "b", rate_hz=10, start_s=2.0, duration_s=8.0)
    sim.fail_node("b", at_s=4.0, recover_s=6.0)
    sim.run(until_s=12.0)

    assert 0.0 < flow.delivery_ratio() < 1.0
    outages = flow.outages()
    assert outages
    worst = max(outages, key=lambda o: o.lost)
    assert worst.start_s >= 3.9
    assert worst.lost >= 15  # at least the two seconds the node was off


def test_recovery_after_reports_time_to_first_delivery_and_loss():
    sim = Simulation(
        [Node(n, trickle=FAST) for n in ("a", "b", "c", "d")],
        diamond("a", "b", "c", "d", PerfectWire()),
        seed=0,
    )
    flow = sim.stream("a", "d", rate_hz=20, start_s=3.0, duration_s=57.0)
    sim.run(until_s=3.0)
    relay = "b" if sim.route_via("a", "d") == "a-b" else "c"
    sim.fail_node(relay, at_s=5.0)
    sim.run(until_s=61.0)

    recovery = flow.recovery_after(5.0)
    assert recovery.recovered_s is not None
    assert recovery.recovered_s > 0.0
    assert recovery.lost > 0
    # After it heals, the stream is whole again.
    assert flow.delivery_ratio(start_s=5.0 + recovery.recovered_s + 1.0) == 1.0


def test_recovery_after_with_no_loss_is_zero():
    flow = Flow(src="a", dest="b", flow_id=0)
    for seq in range(10):
        flow.record_sent(seq, seq * 0.1)
        flow.record_received(seq, seq * 0.1 + 0.01)
    recovery = flow.recovery_after(0.35)
    assert recovery.lost == 0
    assert recovery.recovered_s == pytest.approx(0.05)


def test_recovery_after_that_never_recovers_is_none():
    flow = Flow(src="a", dest="b", flow_id=0)
    for seq in range(10):
        flow.record_sent(seq, seq * 0.1)
        if seq < 3:
            flow.record_received(seq, seq * 0.1 + 0.01)
    recovery = flow.recovery_after(0.25)
    assert recovery.recovered_s is None
    assert recovery.lost == 7


def test_outages_group_consecutive_losses():
    flow = Flow(src="a", dest="b", flow_id=0)
    delivered = {0, 1, 4, 5, 9}
    for seq in range(10):
        flow.record_sent(seq, float(seq))
        if seq in delivered:
            flow.record_received(seq, float(seq))
    assert flow.outages() == [
        Outage(start_s=2.0, end_s=3.0, lost=2),
        Outage(start_s=6.0, end_s=8.0, lost=3),
    ]
    assert flow.outages(min_lost=3) == [Outage(start_s=6.0, end_s=8.0, lost=3)]


def test_empty_flow_has_no_ratio():
    flow = Flow(src="a", dest="b", flow_id=0)
    assert flow.delivery_ratio() is None


def test_latency_is_receive_minus_send():
    flow = Flow(src="a", dest="b", flow_id=0)
    flow.record_sent(0, 1.0)
    flow.record_received(0, 1.25)
    assert flow.latencies_s() == [pytest.approx(0.25)]


def test_restored_after_waits_for_sustained_delivery_not_one_lucky_packet():
    flow = Flow(src="a", dest="b", flow_id=0)
    # 10 Hz; lost from t=1.0, one stray packet gets through at 1.5, steady again from 3.0.
    for seq in range(60):
        t = seq * 0.1
        flow.record_sent(seq, t)
        if t < 1.0 or abs(t - 1.5) < 1e-9 or t >= 3.0:
            flow.record_received(seq, t + 0.01)
    assert flow.recovery_after(1.0).recovered_s == pytest.approx(0.5)
    restored = flow.restored_after(1.0, window_s=1.0, ratio=0.95)
    assert restored == pytest.approx(2.0)


def test_restored_after_is_none_when_delivery_never_steadies():
    flow = Flow(src="a", dest="b", flow_id=0)
    for seq in range(40):
        flow.record_sent(seq, seq * 0.1)
        if seq % 2 == 0:
            flow.record_received(seq, seq * 0.1)
    assert flow.restored_after(0.0, window_s=1.0, ratio=0.95) is None


def test_a_flow_refuses_out_of_order_sends_and_unknown_receipts():
    flow = Flow(src="a", dest="b", flow_id=0)
    flow.record_sent(0, 1.0)
    with pytest.raises(ValueError):
        flow.record_sent(0, 2.0)  # duplicate seq
    with pytest.raises(ValueError):
        flow.record_sent(1, 0.5)  # earlier than the last send
    with pytest.raises(ValueError):
        flow.record_received(7, 3.0)  # never sent


# --- what became of each lost packet (#223) ---------------------------------


def _sent(n: int) -> Flow:
    flow = Flow(src="a", dest="c", flow_id=0)
    for seq in range(n):
        flow.record_sent(seq, float(seq))
    return flow


def test_fate_of_a_delivered_packet_is_delivered():
    flow = _sent(1)
    flow.record_hop(0, Hop(0.0, "a", "b"))
    flow.record_heard(0, "b")
    flow.record_hop(0, Hop(0.1, "b", "c"))
    flow.record_heard(0, "c")
    flow.record_received(0, 0.2)
    assert flow.fate(0) == "delivered"


def test_a_packet_no_radio_ever_sent_was_not_sent():
    # The source had no route (or was down): the router never emitted it.
    flow = _sent(1)
    assert flow.fate(0) == "not_sent"


def test_a_packet_whose_last_hop_was_never_heard_was_lost_on_air():
    flow = _sent(1)
    flow.record_hop(0, Hop(0.0, "a", "b"))
    flow.record_heard(0, "b")
    flow.record_hop(0, Hop(0.1, "b", "c"))
    assert flow.fate(0) == "lost_on_air"
    assert flow.last_hop(0) == Hop(0.1, "b", "c")


def test_a_packet_a_relay_heard_but_never_sent_on_was_dropped_at_the_relay():
    flow = _sent(1)
    flow.record_hop(0, Hop(0.0, "a", "b"))
    flow.record_heard(0, "b")
    assert flow.fate(0) == "dropped_at_relay"


def test_a_packet_a_radio_sent_twice_looped():
    # a -> b -> a -> b ... until the TTL ran out: a loop, whatever the last
    # hop's own fate was.
    flow = _sent(1)
    for i, (snd, to) in enumerate([("a", "b"), ("b", "a"), ("a", "b"), ("b", "a")]):
        flow.record_hop(0, Hop(i * 0.05, snd, to))
        flow.record_heard(0, to)
    assert flow.fate(0) == "looped"


def test_fates_count_every_outcome_over_a_window():
    flow = _sent(4)
    flow.record_hop(0, Hop(0.0, "a", "c"))
    flow.record_heard(0, "c")
    flow.record_received(0, 0.1)
    flow.record_hop(1, Hop(1.0, "a", "b"))  # lost on air
    flow.record_hop(2, Hop(2.0, "a", "b"))  # dropped at b
    flow.record_heard(2, "b")
    # 3 was never sent
    assert flow.fates() == {
        "delivered": 1,
        "looped": 0,
        "lost_on_air": 1,
        "dropped_at_relay": 1,
        "not_sent": 1,
    }
    assert set(flow.fates()) == set(FATES)
    assert flow.fates(1.0, 2.0)["delivered"] == 0
    assert sum(flow.fates(1.0, 2.0).values()) == 2


def test_a_flow_refuses_hops_for_packets_never_sent():
    flow = _sent(1)
    with pytest.raises(ValueError):
        flow.record_hop(3, Hop(0.0, "a", "b"))
    with pytest.raises(ValueError):
        flow.record_heard(3, "b")


def test_a_simulated_stream_records_each_hop_it_took():
    sim = Simulation(
        [Node(n, trickle=FAST) for n in ("a", "b", "c")],
        path(["a", "b", "c"], PerfectWire()),
        seed=0,
    )
    flow = sim.stream("a", "c", rate_hz=10, start_s=3.0, duration_s=1.0)
    sim.run(until_s=5.0)

    assert flow.delivery_ratio() == 1.0
    assert flow.fates()["delivered"] == len(flow.sent)
    assert [(h.sender, h.to) for h in flow.hops(0)] == [("a", "b"), ("b", "c")]


def test_a_simulated_stream_to_a_dead_radio_is_lost_on_air_then_not_sent():
    sim = _pair_sim()
    flow = sim.stream("a", "b", rate_hz=10, start_s=2.0, duration_s=1.0)
    sim.fail_node("b", at_s=2.5)
    sim.fail_node("a", at_s=2.75)
    sim.run(until_s=4.0)

    assert flow.fates(2.0, 2.45)["delivered"] == 5
    # a still routes to b, so it sends; nobody is there to hear it.
    assert flow.fates(2.55, 2.7) == {**dict.fromkeys(FATES, 0), "lost_on_air": 2}
    last = flow.last_hop(6)
    assert last is not None and (last.sender, last.to) == ("a", "b")
    # a is off: its packets never leave it.
    assert flow.fates(2.8, 3.0)["not_sent"] == len(flow._window(2.8, 3.0))


def test_latency_quantile_is_the_nearest_rank_of_the_delivered_packets():
    flow = Flow(src="a", dest="b", flow_id=0)
    for seq in range(100):
        flow.record_sent(seq, float(seq))
        flow.record_received(seq, seq + (seq + 1) / 100.0)
    flow.record_sent(100, 100.0)  # lost: no latency, so not ranked

    assert flow.latency_quantile_s(0.5) == pytest.approx(0.50)
    assert flow.latency_quantile_s(0.95) == pytest.approx(0.95)
    assert flow.latency_quantile_s(0.99) == pytest.approx(0.99)
    assert flow.latency_quantile_s(0.0) == pytest.approx(0.01)
    assert flow.latency_quantile_s(1.0) == pytest.approx(1.00)


def test_latency_quantile_of_a_flow_with_nothing_delivered_is_none():
    flow = Flow(src="a", dest="b", flow_id=0)
    flow.record_sent(0, 1.0)
    assert flow.latency_quantile_s(0.5) is None
    with pytest.raises(ValueError):
        flow.latency_quantile_s(1.5)


def _stream_frame_lengths(payload_bytes: int) -> tuple[list[int], Flow]:
    sim = _pair_sim()
    lengths: list[int] = []

    def hook(_link: str, frame: bytes) -> bool:
        if find_payload(frame) is not None:
            lengths.append(len(frame))
        return False

    sim.on_frame("b", hook)
    flow = sim.stream(
        "a", "b", rate_hz=10, start_s=2.0, duration_s=1.0, payload_bytes=payload_bytes
    )
    sim.run(until_s=4.0)
    return lengths, flow


def test_a_streams_payload_bytes_set_its_packets_size_on_the_air():
    small, _ = _stream_frame_lengths(12)
    large, flow = _stream_frame_lengths(512)

    assert len(small) == len(large) == 10
    assert all(b - a == 500 for a, b in zip(small, large))
    # Padded packets are still recognised as the flow's at the destination.
    assert flow.delivery_ratio() == 1.0


def test_a_burst_sends_its_packets_together_once_per_period():
    sim = _pair_sim()
    flow = sim.stream("a", "b", rate_hz=2, start_s=2.0, duration_s=2.0, burst=5)
    sim.run(until_s=5.0)

    assert len(flow.sent) == 20
    assert sorted({t for _, t in flow.sent}) == pytest.approx([2.0, 2.5, 3.0, 3.5])
    assert flow.delivery_ratio() == 1.0


def test_a_burst_of_large_packets_queues_behind_itself_on_a_slow_radio():
    # Default Trickle: FAST's OGMs would collide with the data on a radio
    # that does not listen before talking.
    nodes = [Node(n) for n in ("a", "b")]
    link = pair("a", "b", PerfectWire(), medium=Medium(LoRaPhy(sf=7, bw_hz=125e3)))
    link.tx_delay_s = 0.0
    sim = Simulation(nodes, [link], seed=0, timing="arrival")
    flow = sim.stream(
        "a", "b", rate_hz=0.5, start_s=5.0, duration_s=10.0, payload_bytes=150, burst=4
    )
    sim.run(until_s=20.0)

    assert flow.delivery_ratio() >= 0.75  # the rest collide with OGMs
    # The last of each burst waits out three airtimes the first does not.
    assert flow.latency_quantile_s(0.99) > 3 * flow.latency_quantile_s(0.0)


@pytest.mark.parametrize(
    ("payload_bytes", "burst"), [(11, 1), (12, 0)], ids=["too-small", "no-burst"]
)
def test_a_stream_refuses_a_packet_too_small_to_mark_or_an_empty_burst(
    payload_bytes: int, burst: int
):
    sim = _pair_sim()
    with pytest.raises(ValueError):
        sim.stream(
            "a",
            "b",
            rate_hz=1,
            start_s=1.0,
            duration_s=1.0,
            payload_bytes=payload_bytes,
            burst=burst,
        )
