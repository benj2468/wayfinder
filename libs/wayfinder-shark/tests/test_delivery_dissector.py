"""End-to-end tests for design 46's packets in wayfinder.lua: tracked data
(`UnicastTracked`, `UnicastTrackedOpen`) and the reports about it
(`DeliveryReport`, `DeliveryReportOpen`).

Mirrors the four packed structs in libs/batman/src/wire.rs. The open-mesh types
are the other two without their tag.
"""

import struct

import pytest

ETH_P_BATMAN = 0x4305

UNICAST_TRACKED = 0x0F
DELIVERY_REPORT = 0x10
UNICAST_TRACKED_OPEN = 0x11
DELIVERY_REPORT_OPEN = 0x12

SOURCE = b"\x02\x00\x00\x00\x00\x01"
SINK = b"\x02\x00\x00\x00\x00\x02"

DATA_TAG = bytes(range(8))
REPORT_TAG = bytes(range(16))


def frame(packet_type: int, dest: bytes, orig: bytes, rest: bytes) -> bytes:
    body = struct.pack(">BBB", packet_type, 5, 50) + dest + orig + rest
    return dest + orig + struct.pack(">H", ETH_P_BATMAN) + body


def data(packet_type: int, tag: bytes) -> bytes:
    rest = struct.pack(">II", 7, 41) + tag + b"payload"
    return frame(packet_type, SINK, SOURCE, rest)


def report(packet_type: int, tag: bytes) -> bytes:
    rest = struct.pack(">IIQ", 7, 41, 0b1011) + tag
    return frame(packet_type, SOURCE, SINK, rest)


@pytest.mark.parametrize(
    "packet_type,tag",
    [(UNICAST_TRACKED, DATA_TAG), (UNICAST_TRACKED_OPEN, b"")],
)
def test_tracked_data_decodes(dissect, packet_type, tag):
    want = {
        "wayfinder.type": f"{packet_type:#04x}",
        "wayfinder.delivery.ttl": "50",
        "wayfinder.delivery.dest": "02:00:00:00:00:02",
        "wayfinder.delivery.orig": "02:00:00:00:00:01",
        "wayfinder.delivery.epoch": "7",
        "wayfinder.delivery.seqno": "41",
        "wayfinder.delivery.payload": b"payload".hex(),
    }
    assert dissect(data(packet_type, tag), list(want)) == want


@pytest.mark.parametrize(
    "packet_type,tag",
    [(DELIVERY_REPORT, REPORT_TAG), (DELIVERY_REPORT_OPEN, b"")],
)
def test_a_report_decodes(dissect, packet_type, tag):
    want = {
        "wayfinder.type": f"{packet_type:#04x}",
        "wayfinder.delivery.dest": "02:00:00:00:00:01",
        "wayfinder.delivery.orig": "02:00:00:00:00:02",
        "wayfinder.delivery.epoch": "7",
        "wayfinder.delivery.highest": "41",
        "wayfinder.delivery.bitmap": "0x000000000000000b",
    }
    assert dissect(report(packet_type, tag), list(want)) == want


@pytest.mark.parametrize(
    "raw,tag",
    [
        (data(UNICAST_TRACKED, DATA_TAG), DATA_TAG),
        (report(DELIVERY_REPORT, REPORT_TAG), REPORT_TAG),
    ],
)
def test_the_tag_decodes(dissect, raw, tag):
    got = dissect(raw, ["wayfinder.delivery.tag"])
    assert got["wayfinder.delivery.tag"] == tag.hex()


def test_a_truncated_header_is_not_decoded(dissect):
    """Every field sits at a fixed offset, so a short frame gets its type and
    nothing else, and no Lua error."""
    raw = report(DELIVERY_REPORT, REPORT_TAG)[:40]
    got = dissect(raw, ["wayfinder.type", "wayfinder.delivery.highest"])
    assert got["wayfinder.type"] == "0x10"
    assert not got["wayfinder.delivery.highest"]
