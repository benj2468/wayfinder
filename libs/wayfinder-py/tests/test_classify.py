"""`PyDriver.classify`: a staged frame's class, read through the router (design 80 §3.1)."""

import pytest
import wayfinder_py as wf

MAC_A = b"\x02\x00\x00\x00\x00\x01"
MAC_B = b"\x02\x00\x00\x00\x00\x02"


def _converged():
    a = wf.PyDriver(wf.PyMac(MAC_A), [(50, 500)])
    b = wf.PyDriver(wf.PyMac(MAC_B), [(50, 500)])
    now = 0
    for _ in range(200):
        now += 10
        for src, dst in ((a, b), (b, a)):
            src.tick(now)
            while (frame := src.poll_egress(0)) is not None:
                dst.push_rx(0, frame)
    return a, now


def _host_frame(dscp: int) -> bytes:
    ip = bytearray(20)
    ip[0], ip[1], ip[9] = 0x45, dscp << 2, 17
    return b"\x02\x00\x00\x00\x00\x09\x02\x00\x00\x00\x00\x08\x08\x00" + bytes(ip)


@pytest.mark.parametrize(("dscp", "want"), [(46, "urgent"), (8, "bulk"), (0, "normal")])
def test_classify_names_a_marked_unicasts_class(dscp, want):
    a, now = _converged()
    while a.poll_egress(0) is not None:
        pass
    a.queue_local_send(wf.PyMac(MAC_B), _host_frame(dscp))
    a.tick(now + 1)
    frames = []
    while (frame := a.poll_egress(0)) is not None:
        frames.append(frame)
    data = [f for f in frames if f[:6] == MAC_B]
    assert data, "data to a converged neighbour is staged"
    assert a.classify(data[0]) == want


def test_classify_calls_another_protocol_control_and_refuses_a_short_frame():
    a, _ = _converged()
    arp = MAC_B + MAC_A + b"\x08\x06" + bytes(28)
    assert a.classify(arp) == "control"
    with pytest.raises(wf.MalformedFrameError):
        a.classify(b"\x00" * 5)
