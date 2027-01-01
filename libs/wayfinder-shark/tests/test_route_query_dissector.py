"""Design 73 §4's `RouteQuestion` and `RouteVouch` in wayfinder.lua.

Mirrors `BatmanRouteQueryPacket` in libs/batman/src/wire.rs: type, version,
the destination asked about and its advert's number, then the pairwise
trailer.
"""

import struct

import pytest

ETH_P_BATMAN = 0x4305
NODE1 = b"\x02\x00\x00\x00\x00\x01"
NODE2 = b"\x02\x00\x00\x00\x00\x02"
DEST = b"\x02\x00\x00\x00\x00\x09"


@pytest.mark.parametrize("ptype", [0x13, 0x14])
def test_route_query_decodes_destination_seqno_and_trailer(dissect, ptype):
    payload = struct.pack(">BB", ptype, 6) + DEST + struct.pack(">I", 70000)
    payload += bytes(24)
    frame = NODE1 + NODE2 + struct.pack(">H", ETH_P_BATMAN) + payload
    fields = [
        "wayfinder.route_query.dest",
        "wayfinder.route_query.seqno",
        "wayfinder.route_query.trailer",
    ]
    result = dissect(frame, fields)
    assert result["wayfinder.route_query.dest"] == "02:00:00:00:00:09"
    assert result["wayfinder.route_query.seqno"] == "70000"
    assert len(result["wayfinder.route_query.trailer"].replace(":", "")) == 48
