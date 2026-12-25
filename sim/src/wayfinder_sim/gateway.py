"""Small meshes joined by Linux gateways (design 65).

Wayfinder routes inside one mesh. Between two meshes, a Linux machine with a
node in each of them forwards IP packets, as any router between two networks
does, and a second machine stands by to take over if it dies.
`JoinedMeshes` plays those machines on top of a `Simulation`: every host sends
real Ethernet frames carrying IPv4 packets, each mesh carries them with the
real routing code, and the gateways forward them here, in Python.

What it takes from the real thing is a figure and a rule. The figure is how
long a standby needs (`TAKEOVER_S`). The rule is keepalived's with `nopreempt`:
a gateway that comes back waits as the standby. To run real Linux gateways over
simulated radios instead, see `live.LiveRun`.

Not modelled: the gateways' own keep-alive messages (VRRP) and ARP, whose
airtime is not counted, and a split where the gateways are both up but cannot
hear each other.
"""

from __future__ import annotations

import dataclasses
import struct
from collections.abc import Iterable, Mapping, Sequence

from .scenario import Simulation
from .traffic import Flow, decode_payload, encode_payload

__all__ = ["TAKEOVER_S", "Gateway", "JoinedMeshes"]

TAKEOVER_S = 3.6
"""How long after a gateway dies its standby carries traffic: VRRP's default
detection time, one advert a second and three missed. Two Linux gateways
running keepalived over simulated radios took 3.0 to 3.2 s (design 65)."""

_POLL_S = 0.05
"""How often the gateways' power is checked."""

_IPV4 = struct.Struct(">BBHHHBBH4s4s")
_UDP = struct.Struct(">HHHH")
_ETHERTYPE_IPV4 = b"\x08\x00"
_IP_AT = 14
_TTL_AT = _IP_AT + 8
_DEST_AT = _IP_AT + 16
_PORT = 7000
_MARK_BYTES = len(encode_payload(0, 0))


@dataclasses.dataclass(frozen=True)
class Gateway:
    """One Linux machine with a node in every mesh it joins."""

    name: str
    nodes: Mapping[str, str]
    """Its node in each mesh: mesh name to node name."""


class JoinedMeshes:
    """Meshes of one `Simulation` joined by IP gateways."""

    def __init__(
        self,
        sim: Simulation,
        meshes: Mapping[str, Iterable[str]],
        gateways: Sequence[Gateway],
        *,
        takeover_s: float = TAKEOVER_S,
        ttl: int = 64,
    ) -> None:
        """`meshes` names each mesh and the nodes in it, the gateways' own
        included. The links that carry each mesh are the simulation's: give
        each mesh its own, or its nodes will hear the others and merge with
        them. A single mesh needs no gateway, which is how to send the same
        packets over one mesh for comparison. Every gateway joins every mesh. The first one listed is active,
        and the rest stand by in order. `ttl` is what packets start with."""
        self._sim = sim
        self._takeover_s = takeover_s
        self._ttl = ttl
        self._mesh_of: dict[str, str] = {}
        for mesh, members in meshes.items():
            for node in members:
                if node in self._mesh_of:
                    raise ValueError(f"node {node!r} is in two meshes")
                self._mesh_of[node] = mesh
        if not gateways and len(meshes) > 1:
            raise ValueError("joining meshes takes at least one gateway")
        self._gateways = {g.name: g for g in gateways}
        self._gateway_of: dict[str, Gateway] = {}
        for gateway in gateways:
            if set(gateway.nodes) != set(meshes):
                raise ValueError(f"gateway {gateway.name!r} must join every mesh")
            for mesh, node in gateway.nodes.items():
                if self._mesh_of.get(node) != mesh:
                    raise ValueError(
                        f"gateway {gateway.name!r}: node {node!r} is not in {mesh!r}"
                    )
                self._gateway_of[node] = gateway
        self._address: dict[str, bytes] = {}
        self._node_at: dict[bytes, str] = {}
        for i, node in enumerate(self._mesh_of):
            address = bytes((10, 0, *(i + 1).to_bytes(2, "big")))
            self._address[node] = address
            self._node_at[address] = node
            sim.on_local(node, self._receiver(node))
        self._flows: dict[int, Flow] = {}
        self._active = gateways[0].name if gateways else ""
        self._down_since: dict[str, float] = {}
        if gateways:
            sim.every(_POLL_S, self._watch)

    @property
    def active(self) -> str | None:
        """The gateway carrying traffic between the meshes now, or `None` while
        the last one that did is down and no standby has taken over."""
        return self._active if self._active and self._is_up(self._active) else None

    def fail_gateway(
        self, name: str, *, at_s: float, recover_s: float | None = None
    ) -> None:
        """Power off the whole machine at `at_s`, every node on it at once,
        and boot it again at `recover_s` if given."""
        for node in self._gateways[name].nodes.values():
            self._sim.fail_node(node, at_s=at_s, recover_s=recover_s)

    def stream(
        self,
        src: str,
        dest: str,
        *,
        rate_hz: float,
        start_s: float,
        duration_s: float,
        payload_bytes: int = 64,
    ) -> Flow:
        """`Simulation.stream` between any two hosts, in one mesh or in two:
        numbered UDP packets of `payload_bytes`, with their Ethernet, IPv4 and
        UDP headers on top. `Flow.hops` traces them across the gateway."""
        for node in (src, dest):
            if node not in self._mesh_of:
                raise KeyError(node)
            if node in self._gateway_of:
                raise ValueError(f"{node!r} is a gateway's node, not a host")
        if rate_hz <= 0:
            raise ValueError("rate_hz must be positive")
        if payload_bytes < _MARK_BYTES:
            raise ValueError(f"payload_bytes must be at least {_MARK_BYTES}")
        flow = self._sim.open_flow(src, dest)
        self._flows[flow.flow_id] = flow
        self._sim.env.process(
            self._stream_proc(flow, rate_hz, start_s, duration_s, payload_bytes)
        )
        return flow

    def _stream_proc(
        self,
        flow: Flow,
        rate_hz: float,
        start_s: float,
        duration_s: float,
        payload_bytes: int,
    ):
        env = self._sim.env
        yield env.timeout(max(0.0, start_s * 1000.0 - env.now))
        for seq in range(round(duration_s * rate_hz)):
            flow.record_sent(seq, env.now / 1000.0)
            mark = encode_payload(flow.flow_id, seq)
            packet = self._packet(flow.src, flow.dest, mark.ljust(payload_bytes, b"\0"))
            self._route(flow.src, packet)
            yield env.timeout(1000.0 / rate_hz)

    def _packet(self, src: str, dest: str, payload: bytes) -> bytes:
        """An IPv4 packet. Checksums are left at zero: nothing here reads
        them."""
        length = _UDP.size + len(payload)
        return (
            _IPV4.pack(
                0x45,
                0,
                _IPV4.size + length,
                0,
                0,
                self._ttl,
                17,
                0,
                self._address[src],
                self._address[dest],
            )
            + _UDP.pack(_PORT, _PORT, length, 0)
            + payload
        )

    def _route(self, node: str, packet: bytes) -> None:
        """Send `packet` on from `node`: straight to its destination if that is
        in `node`'s mesh, else to the gateway the mesh's hosts know. That is
        the last active one until a standby takes over, dead or not."""
        dest = self._node_at[packet[_DEST_AT - _IP_AT :][:4]]
        mesh = self._mesh_of[node]
        if self._mesh_of[dest] != mesh:
            dest = self._gateways[self._active].nodes[mesh]
        header = bytes(self._sim.mac(dest).bytes) + bytes(self._sim.mac(node).bytes)
        self._sim.host_send(node, header + _ETHERTYPE_IPV4 + packet)

    def _receiver(self, node: str):
        def receive(frame: bytes) -> bool:
            if frame[12:14] != _ETHERTYPE_IPV4 or len(frame) < _IP_AT + _IPV4.size:
                return False
            dest = self._node_at.get(frame[_DEST_AT : _DEST_AT + 4])
            if dest is None:
                return False
            if dest == node:
                self._arrived(frame)
            elif node in self._gateway_of:
                self._forward(self._gateway_of[node], dest, frame)
            return True

        return receive

    def _forward(self, gateway: Gateway, dest: str, frame: bytes) -> None:
        """What the kernel does with a packet for another network: take one
        off its TTL and send it out of the interface its destination is on."""
        ttl = frame[_TTL_AT] - 1
        if ttl <= 0:
            return
        packet = bytearray(frame[_IP_AT:])
        packet[_TTL_AT - _IP_AT] = ttl
        self._route(gateway.nodes[self._mesh_of[dest]], bytes(packet))

    def _arrived(self, frame: bytes) -> None:
        at = _IP_AT + _IPV4.size + _UDP.size
        found = decode_payload(frame[at : at + _MARK_BYTES])
        if found is not None and found[0] in self._flows:
            self._flows[found[0]].record_received(found[1], self._sim.env.now / 1000.0)

    def _is_up(self, name: str) -> bool:
        """A gateway with one dead node is no use, so it steps down whole
        (keepalived's sync group)."""
        return all(self._sim.is_up(n) for n in self._gateways[name].nodes.values())

    def _watch(self) -> None:
        now_s = self._sim.env.now / 1000.0
        for name in self._gateways:
            if self._is_up(name):
                self._down_since.pop(name, None)
            else:
                self._down_since.setdefault(name, now_s)
        since = self._down_since.get(self._active)
        if since is None or now_s - since < self._takeover_s:
            return
        for name in self._gateways:
            if name not in self._down_since:
                self._active = name
                return
