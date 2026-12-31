"""Application traffic: numbered packets sent at a steady rate, and the record
of which arrived when.

Routing state answers "does a path exist"; a `Flow` answers the question a
user of the mesh actually has — "did my packets get through, and for how long
did they not". Every failover number a resilience study reports (time to
recover, packets lost in the gap) is read off one of these, rather than
inferred from when a route table changed: a route can resolve to a next hop
that is already dead, and only traffic notices.

`Simulation.stream` creates and drives a `Flow`; the class itself is plain
bookkeeping with no SimPy in it, so its arithmetic is testable on its own.
"""

from __future__ import annotations

import dataclasses
import math
import struct

__all__ = [
    "FATES",
    "MARK_BYTES",
    "Flow",
    "Hop",
    "Outage",
    "Recovery",
    "decode_payload",
    "encode_payload",
    "find_payload",
]

_MAGIC = b"wfFLOW"
_HEADER = struct.Struct(">6sHI")

MARK_BYTES = _HEADER.size
"""The smallest stream packet: the mark `encode_payload` writes."""


def encode_payload(flow_id: int, seq: int) -> bytes:
    """The bytes a stream sends for packet `seq` of flow `flow_id`."""
    return _HEADER.pack(_MAGIC, flow_id, seq)


def find_payload(frame: bytes) -> tuple[int, int] | None:
    """`(flow_id, seq)` of the stream packet carried somewhere inside a whole
    link frame, else `None`. Payloads are never encrypted, so the stream
    header sits verbatim after the link and BATMAN headers, whatever their
    length."""
    at = frame.find(_MAGIC)
    if at < 0 or len(frame) < at + _HEADER.size:
        return None
    _, flow_id, seq = _HEADER.unpack_from(frame, at)
    return flow_id, seq


def decode_payload(payload: bytes) -> tuple[int, int] | None:
    """`(flow_id, seq)` if `payload` is a stream packet, padded or not, else
    `None` — so an ordinary `Simulation.send` payload passes through to
    `poll_local`."""
    if len(payload) < _HEADER.size or not payload.startswith(_MAGIC):
        return None
    _, flow_id, seq = _HEADER.unpack_from(payload)
    return flow_id, seq


FATES: tuple[str, ...] = (
    "delivered",
    "looped",
    "lost_on_air",
    "dropped_at_relay",
    "not_sent",
)
"""What became of a stream packet (`Flow.fate`), checked in this order:

- `delivered`: it reached the destination.
- `not_sent`: no radio ever put it on the air. The source was down, or its
  router had no route and dropped it.
- `looped`: some radio sent it more than once, so it went round a routing
  loop until its TTL ran out.
- `dropped_at_relay`: the radio its last transmission was addressed to
  received it and never sent it on (no route there, or a router drop).
- `lost_on_air`: the radio its last transmission was addressed to never
  received it: the channel lost it, or that radio was off."""


@dataclasses.dataclass(frozen=True)
class Hop:
    """One transmission of a stream packet."""

    t_s: float
    sender: str
    to: str | None
    """The radio the frame was addressed to, or `None` when its link-layer
    destination is not a radio of the simulation."""


@dataclasses.dataclass(frozen=True)
class Outage:
    """A run of consecutive lost packets: `start_s` and `end_s` are the send
    times of the first and last of them."""

    start_s: float
    end_s: float
    lost: int


@dataclasses.dataclass(frozen=True)
class Recovery:
    """What a flow went through after an event at `event_s`.

    `recovered_s` is the time from the event to the send time of the first
    packet sent at or after it that arrived, or `None` if nothing sent after
    the event ever arrived. That is the *first* packet through, which can
    slip across a path still settling; `Flow.restored_after` is the time to
    sustained delivery, which is what a user experiences as the outage.
    `lost` counts the packets sent from the event up to that one (or to the
    end of the flow, when it never recovered).
    """

    event_s: float
    recovered_s: float | None
    lost: int


@dataclasses.dataclass
class Flow:
    """One stream from `src` to `dest`. `sent` is `(seq, send_time_s)` in
    send order; `received` maps `seq` to its first arrival time."""

    src: str
    dest: str
    flow_id: int
    sent: list[tuple[int, float]] = dataclasses.field(default_factory=list)
    received: dict[int, float] = dataclasses.field(default_factory=dict)
    _hops: dict[int, list[Hop]] = dataclasses.field(default_factory=dict)
    _heard: dict[int, set[str]] = dataclasses.field(default_factory=dict)

    def record_sent(self, seq: int, t_s: float) -> None:
        """Note that packet `seq` left `src` at `t_s`. Sends must arrive in
        order — the next seq, no earlier than the last — since every analysis
        below reads `sent` as a time-ordered sequence."""
        if seq != len(self.sent):
            raise ValueError(
                f"flow {self.flow_id}: expected seq {len(self.sent)}, got {seq}"
            )
        if self.sent and t_s < self.sent[-1][1]:
            raise ValueError(
                f"flow {self.flow_id}: send at {t_s} precedes the last one"
            )
        self.sent.append((seq, t_s))

    def record_received(self, seq: int, t_s: float) -> None:
        """Note that packet `seq` reached `dest` at `t_s`. A duplicate keeps
        the first arrival; a seq never sent is refused rather than counted."""
        if not 0 <= seq < len(self.sent):
            raise ValueError(f"flow {self.flow_id}: received seq {seq} was never sent")
        self.received.setdefault(seq, t_s)

    def record_hop(self, seq: int, hop: Hop) -> None:
        """Note that a radio put packet `seq` on the air (`hop`), in the
        order the transmissions happened."""
        self._check_sent(seq)
        self._hops.setdefault(seq, []).append(hop)

    def record_heard(self, seq: int, node: str) -> None:
        """Note that `node` received packet `seq` in a frame addressed to
        it. Overheard copies addressed to someone else are not recorded:
        a router discards them, so they say nothing about the route."""
        self._check_sent(seq)
        self._heard.setdefault(seq, set()).add(node)

    def _check_sent(self, seq: int) -> None:
        if not 0 <= seq < len(self.sent):
            raise ValueError(f"flow {self.flow_id}: seq {seq} was never sent")

    def hops(self, seq: int) -> list[Hop]:
        """Every transmission of packet `seq`, in order."""
        return list(self._hops.get(seq, ()))

    def last_hop(self, seq: int) -> Hop | None:
        """The last transmission of packet `seq`, or `None` if it never left
        its source: where a lost packet was when it was lost."""
        hops = self._hops.get(seq)
        return hops[-1] if hops else None

    def fate(self, seq: int) -> str:
        """What became of packet `seq`: one of `FATES`."""
        if seq in self.received:
            return "delivered"
        hops = self._hops.get(seq)
        if not hops:
            return "not_sent"
        senders = [h.sender for h in hops]
        if len(set(senders)) < len(senders):
            return "looped"
        if hops[-1].to in self._heard.get(seq, ()):
            return "dropped_at_relay"
        return "lost_on_air"

    def fates(
        self, start_s: float | None = None, end_s: float | None = None
    ) -> dict[str, int]:
        """How many packets sent in `[start_s, end_s]` met each of `FATES`;
        every fate is a key, at zero if none met it."""
        counts = dict.fromkeys(FATES, 0)
        for seq, _ in self._window(start_s, end_s):
            counts[self.fate(seq)] += 1
        return counts

    def _window(
        self, start_s: float | None, end_s: float | None
    ) -> list[tuple[int, float]]:
        return [
            (seq, t)
            for seq, t in self.sent
            if (start_s is None or t >= start_s) and (end_s is None or t <= end_s)
        ]

    def delivery_ratio(
        self, start_s: float | None = None, end_s: float | None = None
    ) -> float | None:
        """Share of packets sent in `[start_s, end_s]` that arrived, or `None`
        when none were sent there — "no data", not zero delivery."""
        window = self._window(start_s, end_s)
        if not window:
            return None
        return sum(1 for seq, _ in window if seq in self.received) / len(window)

    def outages(self, min_lost: int = 1) -> list[Outage]:
        """Every run of at least `min_lost` consecutive lost packets, in
        order. A run still open when the flow ends is reported too."""
        out: list[Outage] = []
        run: list[float] = []
        for seq, t in self.sent:
            if seq in self.received:
                if len(run) >= min_lost:
                    out.append(Outage(run[0], run[-1], len(run)))
                run = []
            else:
                run.append(t)
        if len(run) >= min_lost:
            out.append(Outage(run[0], run[-1], len(run)))
        return out

    def recovery_after(self, event_s: float) -> Recovery:
        """How the flow fared after an event (a failure) at `event_s`."""
        lost = 0
        for seq, t in self.sent:
            if t < event_s:
                continue
            if seq in self.received:
                return Recovery(event_s, t - event_s, lost)
            lost += 1
        return Recovery(event_s, None, lost)

    def restored_after(
        self, event_s: float, *, window_s: float = 2.0, ratio: float = 0.95
    ) -> float | None:
        """Seconds from `event_s` until delivery is *sustained* again: the
        start of the first `window_s` stretch, sent at or after the event, in
        which at least `ratio` of packets arrived. `None` if it never steadies.

        The honest counterpart to `recovery_after`, which stops at the first
        packet through — and one packet slipping across a flapping path is not
        traffic flowing again. Windows must fit inside the flow, so a ragged
        tail never counts as restored.
        """
        sent = [(seq, t) for seq, t in self.sent if t >= event_s]
        if not sent:
            return None
        last = self.sent[-1][1]
        for i, (_, start) in enumerate(sent):
            if start + window_s > last:
                break
            window = [seq for seq, t in sent[i:] if t < start + window_s]
            got = sum(1 for seq in window if seq in self.received)
            if window and got / len(window) >= ratio:
                return start - event_s
        return None

    def latencies_s(self) -> list[float]:
        """One-way latency of every delivered packet, in send order."""
        return [self.received[seq] - t for seq, t in self.sent if seq in self.received]

    def latency_quantile_s(self, q: float) -> float | None:
        """The `q` quantile (0 to 1) of the delivered packets' one-way latency,
        by nearest rank: the latency at least a share `q` of them did not
        exceed, and always one a packet really had. `None` when nothing
        arrived. Lost packets are not ranked, so read it beside
        `delivery_ratio`."""
        if not 0.0 <= q <= 1.0:
            raise ValueError(f"quantile {q} outside [0, 1]")
        ranked = sorted(self.latencies_s())
        if not ranked:
            return None
        return ranked[max(0, math.ceil(q * len(ranked)) - 1)]
