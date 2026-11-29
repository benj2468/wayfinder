"""The `OgmEcho` packet (`BatmanPacketType::OgmEcho`) in wayfinder.lua.

Mirrors `BatmanOgmEchoPacket` in libs/batman/src/wire.rs: type, version, the
originator being answered and that OGM's sequence number.
"""

import struct

ETH_P_BATMAN = 0x4305
NODE1 = b"\x02\x00\x00\x00\x00\x01"
NODE2 = b"\x02\x00\x00\x00\x00\x02"
BROADCAST = b"\xff" * 6


def test_ogm_echo_decodes_originator_and_seqno(dissect):
    payload = struct.pack(">BB", 0x0E, 6) + NODE1 + struct.pack(">I", 70000)
    frame = BROADCAST + NODE2 + struct.pack(">H", ETH_P_BATMAN) + payload
    fields = ["wayfinder.ogm_echo.orig", "wayfinder.ogm_echo.seqno"]
    result = dissect(frame, fields)
    assert result["wayfinder.ogm_echo.orig"] == "02:00:00:00:00:01"
    assert result["wayfinder.ogm_echo.seqno"] == "70000"
