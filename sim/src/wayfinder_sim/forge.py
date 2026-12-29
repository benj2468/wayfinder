"""Hand-built mesh frames, for a scenario acting as an attacker.

Everything here writes raw wire bytes with no router involved and no
guardrails applied — which is the point. A real attacker does not call
`PyDriver.queue_local_send`; it reimplements the wire format from what it
observed on the air and emits whatever it likes. These helpers are that
reimplementation, kept deliberately small and separate from the bindings so
nothing in a scenario can accidentally reach for the blessed encoder and
prove less than it thinks.

The layouts mirror `interfaces::frame::LinkFrame` and
`batman::wire::BatmanOgmPacket`; `test_adversary.py` pins them against a
router that must accept (open mesh) or reject (authenticated mesh) the
result, so drift shows up as a failing test rather than a silent no-op.
"""

from __future__ import annotations

import functools
import hashlib
import random

import wayfinder_py as wf

BATMAN_ETHERTYPE = 0x4305
"""`wayfinder::DEFAULT_BATMAN_ETHER_TYPE` — the protocol field carrying mesh
frames."""

PACKET_OGM = 0x01
PACKET_BCAST = 0x02
PACKET_UNICAST = 0x03
PACKET_MCAST = 0x04
PACKET_CERT_REQ = 0x05
PACKET_CERT_REPLY = 0x06
PACKET_KEEPALIVE = 0x07
PACKET_NEXT_HOP_CHALLENGE = 0x08
PACKET_NEXT_HOP_RESPONSE = 0x09
PACKET_UNICAST_TRACKED = 0x0F
PACKET_DELIVERY_REPORT = 0x10
PACKET_UNICAST_TRACKED_OPEN = 0x11
PACKET_DELIVERY_REPORT_OPEN = 0x12
"""`batman::wire::BatmanPacketType` discriminants, as the first payload
byte."""

OGM_VERSION = wf.BATMAN_VERSION
"""The BATMAN protocol version wayfinder emits, read from the router itself
rather than repeated here.

`handle_rx` checks this byte for exact equality and drops anything else, so a
forge stamping a stale number sends frames that never reach the control being
attacked — every attack then reports HELD because nothing it sent was parsed,
which is the most dangerous way for a security suite to pass."""

LINK_HEADER_LEN = 14
"""`[dst:6][src:6][protocol:2]` — the fixed link header every mesh frame
carries."""


def link_frame(
    dst: wf.PyMac,
    src: wf.PyMac,
    payload: bytes,
    *,
    protocol: int = BATMAN_ETHERTYPE,
) -> bytes:
    """A raw link frame: `[dst][src][protocol big-endian][payload]`.

    `src` is whatever the attacker cares to claim — a link layer stamps it,
    and nothing about the frame proves it.
    """
    return b"".join(
        (
            bytes(dst.bytes),
            bytes(src.bytes),
            protocol.to_bytes(2, "big"),
            payload,
        )
    )


def ogm(
    orig: wf.PyMac,
    seqno: int = 1,
    *,
    ttl: int = 50,
    tq: int = 255,
    flags: int = 0,
    tvlv: bytes = b"",
) -> bytes:
    """An originator message claiming to come from `orig`, with no signature.

    `tq` is the advertised path quality. A forged OGM with `tq=255` and a
    high `ttl` is the classic route-hijack shape: it claims to be the best
    path to `orig` from everywhere at once, so an open mesh converges its
    traffic onto the attacker.
    """
    return b"".join(
        (
            bytes(
                (
                    PACKET_OGM,
                    OGM_VERSION,
                    ttl & 0xFF,
                    flags & 0xFF,
                )
            ),
            (seqno & 0xFFFF_FFFF).to_bytes(4, "big"),
            bytes(orig.bytes),
            bytes((0, tq & 0xFF)),  # reserved padding, then TQ
            len(tvlv).to_bytes(2, "big"),
            tvlv,
        )
    )


def keepalive(seqno: int = 1) -> bytes:
    """A link-local keep-alive heartbeat, single-hop and unrouted. Cheap to
    forge and cheap to send, which is what makes it interesting as a flood."""
    return bytes((PACKET_KEEPALIVE, OGM_VERSION)) + (seqno & 0xFFFF).to_bytes(2, "big")


def next_hop_challenge(nonce: bytes) -> bytes:
    """A next-hop proof challenge: `[type][version][nonce]`, link-local and
    single-hop like `keepalive`. A real challenger derives `nonce` from a PRF
    keyed on its own secret, unpredictable to anyone else; nothing about the
    wire format stops an attacker sending whatever bytes it likes here."""
    return bytes((PACKET_NEXT_HOP_CHALLENGE, OGM_VERSION)) + nonce


def next_hop_response(tag: bytes, *, epoch: int = 0, accepted: int = 0) -> bytes:
    """The answer to a next-hop proof challenge:
    `[type][version][epoch u32 LE][accepted u32 LE][tag]`. `accepted` is how
    many of the challenger's directed frames the responder says it accepted,
    and `epoch` changes when that count starts over (design 36 §4.3). A real
    responder computes `tag` as a pairwise-keyed MAC over the challenger's
    nonce and both numbers — proof of holding a key this forges nothing about;
    this just writes whatever the caller gives it."""
    return (
        bytes((PACKET_NEXT_HOP_RESPONSE, OGM_VERSION))
        + epoch.to_bytes(4, "little")
        + accepted.to_bytes(4, "little")
        + tag
    )


DIRECTED_TRAILER_LEN = 24
"""`[counter:8][tag:16]`, after the body of every directed frame on an
authenticated mesh."""

_P25519 = 2**255 - 19


def _x25519(scalar: bytes, point: bytes) -> bytes:
    """RFC 7748 §5. Not constant time: the keys are a simulation's."""
    k = int.from_bytes(scalar, "little") & ((1 << 255) - 8) | (1 << 254)
    x1 = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    for bit in range(254, -1, -1):
        swap = k >> bit & 1
        if swap:
            x2, z2, x3, z3 = x3, z3, x2, z2
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a, b * b, d * a, c * b
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % _P25519, x1 * (da - cb) ** 2 % _P25519
        x2, z2 = aa * bb % _P25519, e * (aa + 121665 * e) % _P25519
        if swap:
            x2, z2, x3, z3 = x3, z3, x2, z2
    return (x2 * pow(z2, -1, _P25519) % _P25519).to_bytes(32, "little")


@functools.lru_cache(maxsize=1024)
def _pairwise_key(seed: bytes, peer_x_pubkey: bytes) -> bytes:
    secret = hashlib.blake2s(b"wayfinder-x25519-v1" + seed).digest()
    shared = _x25519(secret, peer_x_pubkey)
    return hashlib.blake2s(b"wayfinder-pairwise-v1" + shared).digest()


def pairwise_key(own: wf.PyKeypair, peer_x_pubkey: bytes) -> bytes:
    """The key `own`'s holder shares with the member whose certificate carries
    `peer_x_pubkey`: `wayfinder_auth::Keypair::pairwise_key`. An attacker has
    it for a radio it captured, and for no other pair."""
    return _pairwise_key(bytes(own.seed), bytes(peer_x_pubkey))


def directed_trailer(key: bytes, counter: int, sender: wf.PyMac, body: bytes) -> bytes:
    """The proof the next hop checks on a directed frame `sender` puts on the
    air: `wayfinder_auth::frame_tag` over `body` (everything after the link
    header), behind its replay counter."""
    context = bytes(sender.bytes)
    tag = hashlib.blake2s(
        b"".join(
            (
                b"wayfinder-tag-v2",
                key,
                counter.to_bytes(8, "big"),
                len(context).to_bytes(4, "big"),
                context,
                body,
            )
        )
    ).digest()[:16]
    return counter.to_bytes(8, "big") + tag


_SIGNED_TRAILER_LEN = 72
"""`[counter:8][signature:64]`, after a keep-alive and after a multicast that
one transmission carries to several next hops."""

_KEEPALIVE_COUNTER_TAG = 1 << 63
_UNNUMBERED = frozenset({PACKET_OGM, PACKET_BCAST, PACKET_CERT_REQ, PACKET_CERT_REPLY})
_MCAST_FORM_AT = LINK_HEADER_LEN + 4
_MCAST_FORM_SIGNED = 2


def _hop_proof_len(frame: bytes) -> int:
    """How many bytes at the end of `frame`, from a router on an authenticated
    mesh, prove it to the next hop: `wayfinder_driver_core::required_proof`."""
    if (
        int.from_bytes(frame[12:14], "big") != BATMAN_ETHERTYPE
        or len(frame) <= LINK_HEADER_LEN
        or frame[LINK_HEADER_LEN] in _UNNUMBERED
    ):
        return 0
    kind = frame[LINK_HEADER_LEN]
    if kind == PACKET_KEEPALIVE or (
        kind == PACKET_MCAST and frame[_MCAST_FORM_AT] == _MCAST_FORM_SIGNED
    ):
        return _SIGNED_TRAILER_LEN
    return DIRECTED_TRAILER_LEN


def hop_counter(frame: bytes) -> int | None:
    """The replay counter a router on an authenticated mesh put on `frame`, or
    `None` for a kind that carries none. One sequence covers all it sends."""
    size = _hop_proof_len(frame)
    if size == 0:
        return None
    return int.from_bytes(frame[-size:][:8], "big") & ~_KEEPALIVE_COUNTER_TAG


def renumber(
    frame: bytes, counter: int, sender: wf.PyKeypair, key: bytes | None
) -> bytes:
    """`frame`, one that has a `hop_counter`, proved again under `counter` by
    the radio it names as its sender. `key` is that radio's `pairwise_key` with
    the neighbour the frame is for, which only a keep-alive does without.

    Raises `NotImplementedError` for a multicast to several next hops, whose
    signature is not rebuilt here."""
    size = _hop_proof_len(frame)
    body = frame[LINK_HEADER_LEN : len(frame) - size]
    src = wf.PyMac(frame[6:12])
    if body[0] == PACKET_KEEPALIVE:
        count = (counter | _KEEPALIVE_COUNTER_TAG).to_bytes(8, "big")
        signed = b"wf-keepalive-sig-v1" + bytes(src.bytes) + count
        proof = count + bytes(sender.sign(signed))
    elif size == _SIGNED_TRAILER_LEN:
        raise NotImplementedError("renumbering a multicast to several next hops")
    else:
        assert key is not None
        proof = directed_trailer(key, counter, src, body)
    return frame[:LINK_HEADER_LEN] + body + proof


def tvlv(record_type: int, value: bytes, *, version: int = 1) -> bytes:
    """One TVLV record — `[type][version][len big-endian][value]` — for
    stuffing into `ogm(tvlv=...)`. `batman::wire::TvlvType` names the types
    wayfinder produces (`0x80` cert, `0x81` OGM signature, `0x82`
    revocation)."""
    return (
        bytes((record_type & 0xFF, version & 0xFF))
        + len(value).to_bytes(2, "big")
        + value
    )


def garbage(rng: random.Random, *, min_len: int = 14, max_len: int = 512) -> bytes:
    """Random bytes of a plausible frame length.

    Long enough to clear the link header — a frame shorter than that is
    rejected as malformed at the point of the call, which proves nothing
    about the parser behind it. This is the input that has to be *survived*,
    not understood.
    """
    return bytes(
        rng.getrandbits(8) for _ in range(rng.randint(max(min_len, 1), max_len))
    )


def corrupt(frame: bytes, rng: random.Random, *, bits: int = 1) -> bytes:
    """`frame` with `bits` random bits flipped — a captured frame replayed
    with damage, for probing whether a mangled-but-plausible frame is
    rejected as cleanly as obvious garbage."""
    out = bytearray(frame)
    if not out:
        return bytes(out)
    for _ in range(bits):
        index = rng.randrange(len(out))
        out[index] ^= 1 << rng.randrange(8)
    return bytes(out)
