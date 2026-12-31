"""`Simulation` — the engine that builds one real `wf.PyDriver` per `Node`,
wires a SimPy environment around them, and drives per-node ticking and
per-frame delivery so a scenario only has to describe topology, channels,
and what to record.

SimPy scheduling scheme (see the design writeup for the full rationale):
each node ticks on its own cadence (derived from its fastest Trickle
interval, not a shared global step), and every egressed frame is evaluated
against its link's channel and — if delivered — scheduled as its own
event after the channel's latency. There is no global tick grid: mobility
is a pure function of time, so positions are resolved lazily at whatever
instant an event actually needs them.
"""

from __future__ import annotations

import dataclasses
import hashlib
import itertools
import math
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from random import Random
from typing import Any, Final, Literal

import simpy
import wayfinder_py as wf

from . import NoLinkError, forge
from .adversary import Adversary, CapturedFrame, Wiretap
from .channel import Channel, ChannelSample, PerfectWire, averaging, with_gain
from .insider import Insider
from .interference import (
    DEFAULT_CAPTURE_DB,
    Band,
    Jammer,
    Reaction,
    ReactiveJammer,
    sum_dbm,
    validate_band,
)
from .link import Link
from .medium import Csma, EnergyModel, LoRaPhy, RadioStats, off_time_s
from .mobility import Mobility, Static, Vec3
from .node import Node
from .recorder import Recorder
from .security import Mesh
from .traffic import (
    MARK_BYTES,
    Flow,
    Hop,
    decode_payload,
    encode_payload,
    find_payload,
)
from .wormhole import FramePredicate, Wormhole

Probe = Callable[["Simulation"], Any]
"""A function of the running `Simulation`, sampled once per recorder tick —
typically a closure over `Simulation.distance`/`route_via`/`sample_channel`."""

# Locally-administered OUI (the U/L bit set, per IEEE 802) used for
# auto-derived MACs, so they can never collide with a real vendor OUI.
_AUTO_MAC_OUI = (0x02, 0x00, 0x00, 0x00, 0x00)

# Separates the MAC-prefix draw from the sandbox's other streams of the same
# seed (`libs/wayfinder-sandbox/src/engine.rs`'s `MAC_STREAM`, which must
# match it).
_MAC_STREAM = 0xE703_7ED1_A0B4_28DB
_U64 = (1 << 64) - 1


def _splitmix64(state: int) -> int:
    """The first output of a SplitMix64 stream started at `state`: the
    sandbox's `Rng::next_u64`, so both engines draw the same prefix."""
    z = (state + 0x9E37_79B9_7F4A_7C15) & _U64
    z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & _U64
    z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & _U64
    return z ^ (z >> 31)


FIXED_MACS: Final = "fixed"
"""`Simulation(mac_seed=FIXED_MACS)`: number the automatic MACs
`02:00:00:00:00:<n>` whatever the seed, so every seed runs the same OGM
schedule. For a sandbox file with no `mac_seed`, whose engine does the same, or
for a run compared with one measured before seeds drew their own schedule."""

MacSeed = int | Literal["fixed"] | None
"""What `Simulation(mac_seed=...)` takes: `None` follows the run's seed."""


def _auto_mac_prefix(mac_seed: int | Literal["fixed"]) -> tuple[int, ...]:
    """The first five bytes of every automatic MAC in a run.

    For `FIXED_MACS` it is `_AUTO_MAC_OUI`, as every result before
    wf-k9ff was measured. For a seed, the first byte stays `0x02` (locally
    administered, unicast) and the next four are drawn from it. A router
    seeds its Trickle jitter from bytes 2-5 of its MAC
    (`batman::engine::jitter_seed`): the last three drawn bytes and the
    node's number, so the first drawn byte is never read and a seed chooses
    among 2^24 OGM schedules. Every node of a run shares the prefix and keeps its number
    in the last byte, so the MACs stay distinct."""
    if mac_seed == FIXED_MACS:
        return _AUTO_MAC_OUI
    if (
        isinstance(mac_seed, bool)
        or not isinstance(mac_seed, int)
        or not 0 <= mac_seed <= _U64
    ):
        raise ValueError(f"mac_seed={mac_seed!r} must be an integer in [0, 2**64)")
    drawn = (_splitmix64(mac_seed ^ _MAC_STREAM) & 0xFFFF_FFFF).to_bytes(4, "little")
    return (0x02, *drawn)


# Floor and divisor for deriving a node's tick cadence from its fastest
# Trickle i_min when `Node.tick_interval_ms` isn't set explicitly: fine
# enough to resolve that node's own timer, no finer.
_MIN_TICK_INTERVAL_MS = 10
_MAX_TICK_INTERVAL_MS = 1000
TIMINGS = ("tick", "arrival")
"""The values `Simulation`'s `timing` takes (design 50)."""

_TICK_INTERVAL_DIVISOR = 4
"""A derived tick is `i_min / 4`, clamped to `[10, 1000]` ms. The ceiling
matters on slow schedules: a node's timers only fire on its ticks, so an
18-second tick for a 75-second `i_min` quantises every emission onto a coarse
grid — and with every node on the same grid, onto the same instants."""


@dataclasses.dataclass(eq=False)
class _Exchange:
    """One frame's life on a radio that resends (`Medium.csma`), across all of
    its attempts."""

    src: str
    acked: simpy.Event
    """Fired when an ACK for the frame reaches `src`."""
    handed_up: set[str] = dataclasses.field(default_factory=set)
    """Nodes whose radio has passed the frame to its router. A later attempt
    reaching one of them is a duplicate."""


@dataclasses.dataclass
class _Reception:
    """One frame arriving at one receiver's radio over a contended medium."""

    cut_off: Callable[[], bool]
    """Asked when the frame ends here: whether the transmitter powered off
    while sending it."""
    rng: Random
    """The stream the delivery draw comes from."""
    start_ms: float
    end_ms: float
    rssi_dbm: float
    has_rssi: bool
    """Whether the channel reported a signal level. One that does not
    (`PerfectWire`) collides at equal power but is never jammed — the same
    rule the uncontended path applies."""
    frame: bytes
    metrics: wf.PyLinkMetrics
    delivery_probability: float
    iface: int
    boot: int
    tuning: _Tuning | None
    """What the receiver was tuned to when the frame started. A `tune` since
    replaced the object, so a reception that ends under another one is lost."""
    exchange: _Exchange | None = None
    """The exchange this frame, or this ACK, belongs to. `None` on a link
    without `Medium.csma`, and for an adversary's frames."""
    is_ack: bool = False


@dataclasses.dataclass
class _Listener:
    """A positioned wiretap and what it needs to judge a reception."""

    tap: Wiretap
    mobility: Mobility
    rng: Random
    """Its own stream, so listening never shifts the channel's draws."""
    on_air: list[tuple[float, float, float]] = dataclasses.field(default_factory=list)
    """`(start_ms, end_ms, rssi_dbm)` of every signal reaching it on a
    contended link, for judging collisions."""
    on_hear: Callable[[CapturedFrame], None] | None = None
    """The adversary's policy for what it receives."""

    def sample(self, channel: Channel, tx_pos: Vec3, t_s: float) -> ChannelSample:
        """`channel` must already carry both ends' gains."""
        return channel.evaluate(tx_pos, self.mobility.position(t_s), t_s, self.rng)

    @property
    def antenna_gain_db(self) -> float:
        assert self.tap.at is not None
        return self.tap.at.antenna_gain_db


@dataclasses.dataclass
class _Radio:
    """One node's radio on one contended link."""

    queue: deque[tuple[int, int, bytes]] = dataclasses.field(default_factory=deque)
    """Waiting frames as `(boot, iface, frame)`: the sender's boot epoch, so a
    frame its previous router queued is never sent by the rebooted one."""
    sending: bool = False
    off_until_ms: float = 0.0
    tx_intervals: list[tuple[float, float]] = dataclasses.field(default_factory=list)
    receptions: list[_Reception] = dataclasses.field(default_factory=list)
    rx_busy_until_ms: float = 0.0
    longest_ms: float = 0.0
    """The longest frame it has sent or received, which bounds how far back
    anything still on the air can have started (`_prune`)."""
    busy: list[tuple[float, float]] = dataclasses.field(default_factory=list)
    """`(start_ms, end_ms)` of what this radio sensed on the channel, and of
    the time frames it decoded reserved for their ACKs. Kept only with
    `Medium.csma`, and only as far back as its countdown looks."""

    def sensed(self, start_ms: float, end_ms: float) -> None:
        """The channel is busy over the window, as far as this radio knows."""
        if not self.sending:  # no countdown to look back
            self.busy = [b for b in self.busy if b[1] > start_ms]
        self.busy.append((start_ms, end_ms))

    def transmitted_during(self, start_ms: float, end_ms: float) -> bool:
        """Whether it was transmitting at any point in the window."""
        return any(s < end_ms and e > start_ms for s, e in self.tx_intervals)


@dataclasses.dataclass
class _Tuning:
    """The channel one node's radio on one link was tuned to by
    `Simulation.tune`."""

    band: Band
    ready_ms: float
    """When it can send and receive there: it is deaf and mute before."""


FrameHook = Callable[[str, bytes], bool]
"""Called with `(link name, frame)` for each frame that reaches a node, before
its router sees it. `True` consumes the frame. See `Simulation.on_frame`."""

LocalHook = Callable[[bytes], bool]
"""Called with each payload a router delivers to its own host. `True` consumes
it. See `Simulation.on_local`."""

_HISTORY_MS = 60_000.0
"""How long an adversary's wiretap and radio remember past signals, for
judging overlap with ones still in progress. Far longer than any single
airtime. A member's radio keeps less (`_prune`)."""

_NOISE_POLL_MS = 1.0
"""How often a radio held silent by a jammer listens again. A real one notices
at once, so one waiting out a jammer here resumes up to this much late; much
less would make simulating a jammer that never stops slow."""


@dataclasses.dataclass
class _NodeState:
    node: Node
    mac: wf.PyMac
    driver: wf.PyDriver
    interfaces: dict[int, Link]  # this node's interface index -> the Link on it
    tick_interval_ms: int
    trickle: list[tuple[int, int]]
    keepalive: list[int | None]
    keypair: wf.PyKeypair | None = None
    """This node's mesh identity, when it has one. Retained so a scenario can
    sign or re-enroll on its behalf mid-run."""
    up: bool = True
    # Bumped on every reboot, so a frame already in flight to the old router
    # is not delivered into the new one's queue as if it had just arrived.
    boot: int = 0
    # When this node next ticks for a waiting re-flood, if one waits.
    wake_ms: float | None = None
    # Payloads the router delivered locally that are not stream packets,
    # waiting for `Simulation.poll_local`.
    inbox: deque[bytes] = dataclasses.field(default_factory=deque)
    tx_frames: int = 0
    tx_bytes: int = 0
    hop_counter: int = 0
    """The highest replay counter this boot's router has given a frame it sent."""
    replayed: int = 0
    """Frames this boot has replayed under counters of its own (`replay`). What
    the router sends after them is numbered that much higher."""


class Simulation:
    """A running mesh simulation over `nodes` wired by `links`."""

    def __init__(
        self,
        nodes: Sequence[Node],
        links: Sequence[Link],
        *,
        seed: int = 0,
        mesh: Mesh | None = None,
        timing: str = "tick",
        delivery_seed: int | str | None = None,
        mac_seed: MacSeed = None,
    ) -> None:
        """`mesh`, when given, makes this an *authenticated* mesh: every node
        carrying a `Credential` is enrolled against that root before the run
        starts, its routers sign the OGMs they emit, and unverifiable ones are
        rejected. Left `None` every node is open and unauthenticated, which is
        what a scenario studying routing rather than trust wants.

        `timing` is when a node puts a frame on the air (design 50), one of
        `TIMINGS`:

        - `"tick"`: a received frame is handed to the router at once but
          processed, and its forwards sent, only at the node's next tick, on a
          grid of a phase drawn at boot. Every result published before design
          50 was measured this way, and it stays the default until each
          scenario moves (design 50 §4).
        - `"arrival"`: a node also ticks the moment a frame it received is
          handed to its router, as every driver shell does, and each frame
          waits `U(0, Link.tx_delay_s)` at the head of its radio's queue
          before going out (`Insider.tx_delay_ms` for a captured node). The
          periodic tick still drives the router's timers.

        `delivery_seed`, when given, seeds the channel's per-frame draws
        (fading, drops, transmit jitter) in place of `seed`, and nothing
        else: the tick phases, insiders and adversaries keep `seed`'s
        streams. Re-running a field on other dice this way is a placebo for
        a paired comparison: it shows how far two runs drift apart on noise
        alone.

        `mac_seed` numbers the nodes' automatic MACs under a prefix drawn from
        it. A router seeds its Trickle jitter from its MAC, so this is what
        picks the run's OGM schedule. Left unset it follows `seed`, so runs
        averaged over seeds sample the schedule as well as the channel
        (wf-k9ff). Give another value to draw another schedule for the same
        field, or `FIXED_MACS` for the one schedule every seed used to share.
        It must be in `[0, 2**64)`, the sandbox's range, and both engines
        draw the same MACs from it. Explicit and credential-derived MACs are
        kept: a signed node's schedule follows its `Mesh`'s `root_seed`, so
        draw that from the seed too in a run averaged over seeds."""
        prefix = _auto_mac_prefix(seed & _U64 if mac_seed is None else mac_seed)
        if timing not in TIMINGS:
            raise ValueError(f"timing={timing!r} is not one of {TIMINGS!r}")
        self._timing = timing
        node_list = list(nodes)
        names = [n.name for n in node_list]
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate node names: {names!r}")
        name_set = set(names)
        link_names = [link.name for link in links]
        if len(set(link_names)) != len(link_names):
            # Radios, cuts, wiretaps and jammer scopes are all keyed on a
            # link's name, so two links called "a-b" would silently share them.
            raise ValueError(
                f"duplicate link names: {link_names!r} — give parallel links a name="
            )
        for link in links:
            for endpoint in link.endpoints:
                if endpoint not in name_set:
                    raise ValueError(
                        f"link {link.name!r} references unknown node {endpoint!r}"
                    )

        self.env = simpy.Environment()
        # Two independent RNG streams: `_delivery_rng` drives the actual
        # simulated drops (deterministic given `seed`), `_probe_rng` backs
        # `sample_channel` so charting/inspecting a channel never perturbs
        # the delivery outcome by consuming from the same stream.
        self._seed = seed
        self._delivery_rng = Random(seed if delivery_seed is None else delivery_seed)
        self._probe_rng = Random(seed)

        self._links = list(links)
        self._mesh = mesh
        self._taps: dict[str, list[Wiretap]] = {}
        self._listeners: dict[str, list[_Listener]] = {}
        self._adversaries: dict[str, Adversary] = {}
        # Link channels with an adversary's gain, per `(link, gain)`.
        self._gained_channels: dict[tuple[int, float], Channel] = {}
        # A transmitting adversary's radio, stream and counters, the first two
        # per `(adversary, link)` as a member's are.
        self._adversary_radios: dict[tuple[str, str], _Radio] = {}
        self._adversary_rngs: dict[tuple[str, str], Random] = {}
        self._adversary_stats: defaultdict[str, RadioStats] = defaultdict(RadioStats)
        node_by_name = {n.name: n for n in node_list}

        # Assign each node's interface indices and per-interface trickle
        # config in link-declaration order, and remember, for each link,
        # which interface index it landed on for each of its endpoints (so
        # delivery can look up the receiving side's interface).
        self._link_iface: dict[int, dict[str, int]] = {}
        node_interfaces: dict[str, dict[int, Link]] = {name: {} for name in names}
        node_trickle: dict[str, list[tuple[int, int]]] = {name: [] for name in names}
        node_keepalive: dict[str, list[int | None]] = {name: [] for name in names}
        for link in self._links:
            for endpoint in link.endpoints:
                iface = len(node_trickle[endpoint])
                node_interfaces[endpoint][iface] = link
                self._link_iface.setdefault(id(link), {})[endpoint] = iface
                trickle = (
                    link.trickle
                    if link.trickle is not None
                    else node_by_name[endpoint].trickle
                )
                node_trickle[endpoint].append(trickle)
                keepalive = (
                    link.tx_keepalive_interval_ms
                    if link.tx_keepalive_interval_ms is not None
                    else node_by_name[endpoint].tx_keepalive_interval_ms
                )
                node_keepalive[endpoint].append(keepalive)

        # A node's links are its router interfaces, and the router holds a
        # fixed `wf.MAX_INTERFACES` of them. The driver drops the surplus (with
        # a warning nobody reads in a sweep), so a node past the cap goes mute
        # on links this topology says are up — and the only symptom is a route
        # that never converges, which reads as a routing or trust result rather
        # than a wiring mistake. Refuse the topology instead of measuring it.
        overloaded = {
            name: len(ifaces)
            for name, ifaces in node_interfaces.items()
            if len(ifaces) > wf.MAX_INTERFACES
        }
        if overloaded:
            detail = ", ".join(
                f"{name!r} has {count}" for name, count in sorted(overloaded.items())
            )
            raise ValueError(
                f"a node may have at most wf.MAX_INTERFACES={wf.MAX_INTERFACES} "
                f"links, one per router interface: {detail}"
            )

        # A pair of node names -> the (possibly shared-LAN) Link joining
        # them, for `sample_channel`'s probing.
        self._link_for_pair: dict[frozenset[str], Link] = {}
        for link in self._links:
            for a, b in itertools.combinations(link.endpoints, 2):
                self._link_for_pair[frozenset((a, b))] = link

        self._states: dict[str, _NodeState] = {}
        for idx, node in enumerate(node_list, start=1):
            keypair = self._identity_for(node)
            if keypair is not None:
                # A certificate binds key to MAC, so an authenticated node's
                # address is not a free choice: it is whatever its key
                # derives. Silently overriding an explicitly requested MAC
                # would hide that, so refuse instead.
                if node.mac is not None:
                    raise ValueError(
                        f"node {node.name!r} has a credential, so its MAC is "
                        f"derived from its key — remove the explicit mac="
                    )
                mac = keypair.derived_mac
            elif node.mac is not None:
                mac = node.mac
            else:
                mac = wf.PyMac(bytes((*prefix, idx)))
            driver = self._build_driver(
                node,
                mac,
                node_trickle[node.name],
                node_keepalive[node.name],
                node_interfaces[node.name],
                keypair,
                boot=0,
            )
            tick_interval_ms = node.tick_interval_ms
            if tick_interval_ms is None:
                i_mins = [t[0] for t in node_trickle[node.name]] or [node.trickle[0]]
                tick_interval_ms = min(
                    _MAX_TICK_INTERVAL_MS,
                    max(_MIN_TICK_INTERVAL_MS, min(i_mins) // _TICK_INTERVAL_DIVISOR),
                )
            self._states[node.name] = _NodeState(
                node=node,
                mac=mac,
                driver=driver,
                interfaces=node_interfaces[node.name],
                tick_interval_ms=tick_interval_ms,
                trickle=node_trickle[node.name],
                keepalive=node_keepalive[node.name],
                keypair=keypair,
            )

        self._probes: dict[str, Probe] = {}
        self._recorder: Recorder | None = None
        self._down_links: set[str] = set()
        self._failure_windows: dict[tuple[str, str], list[tuple[float, float]]] = {}
        self._radios: dict[tuple[str, str], _Radio] = {}
        self._jammers: list[Jammer | ReactiveJammer] = []
        # Each reactive jammer's own draws for what it hears, so adding one
        # never shifts the channel's stream: keyed by `id(jammer)`.
        self._reactive: dict[int, tuple[ReactiveJammer, Random]] = {}
        # The adversary behind each reactive jammer `jam` fielded, keyed by
        # `id(jammer)`: it hears with that adversary's antenna and fires
        # only the bursts that adversary's budget pays for.
        self._reactive_owner: dict[int, Adversary] = {}
        # Each adversary's jamming windows, `[start_s, end_s, jammer]`, the end
        # cut short when its budget runs out.
        self._jams: dict[str, list[list]] = {}
        # Fired when an adversary's frame spends from its budget, so a jammer
        # watching that budget re-reads its deadline.
        self._spent_events: dict[str, simpy.Event] = {}
        self._receivers: dict[tuple[int, str], tuple[str, ...]] = {}
        # Keyed by `(node, link name)`: one radio per node per link, as
        # `_radios` is. `radio_stats` sums a node's.
        self._radio_stats: dict[tuple[str, str], RadioStats] = {}
        # Radios moved off their link's own channel, keyed as `_radios` is.
        self._tunings: dict[tuple[str, str], _Tuning] = {}
        self._frame_hooks: dict[str, list[FrameHook]] = {}
        self._local_hooks: dict[str, list[LocalHook]] = {}
        self._compromised: set[str] = set()
        self._compromise_discards: dict[str, int] = {}
        # Wire bytes of every revocation issued, keyed by the revoked node's
        # name — what a compromised node's firmware watches for and discards.
        self._revocation_bytes: dict[str, list[bytes]] = {}
        self._flows: list[Flow] = []
        # Each radio by its link-layer address, to name the radio a stream
        # hop was addressed to (`Flow.record_hop`).
        self._mac_names: dict[bytes, str] = {
            bytes(st.mac.bytes): n for n, st in self._states.items()
        }
        # Each wormhole is listed under both of its ends.
        self._wormholes: dict[str, Wormhole] = {}
        # Forwarding misbehaviour by node name, with the stream it draws from.
        self._insiders: dict[str, tuple[Insider, Random]] = {}
        self._insider_drops: dict[str, int] = {}
        self._insider_delays: dict[str, int] = {}
        self._insider_junked: dict[str, int] = {}
        self._insider_replayed: dict[str, int] = {}
        # Under arrival timing, when the last frame staged on a link with no
        # medium leaves, per `(node, link name)`, with the boot it was staged
        # in: the next one waits for it (design 50 §3.2).
        self._wire_free: dict[tuple[str, str], tuple[int, float]] = {}

        for name in self._states:
            self.env.process(self._tick_proc(name))

    def _build_driver(
        self,
        node: Node,
        mac: wf.PyMac,
        trickle: list[tuple[int, int]],
        keepalive: list[int | None],
        interfaces: dict[int, Link],
        keypair: wf.PyKeypair | None,
        boot: int,
    ) -> wf.PyDriver:
        """A fresh router for `node` — at construction, and again on every
        reboot, which is what makes a reboot lose everything the old one
        learned.

        Seeded with this boot's nonce session (design 51 §4.4), as a real
        node draws one from its RNG at every boot. Derived from the run seed,
        so a run stays reproducible, and from the boot count, so a rebooted
        node's challenge nonces differ from its last boot's, as on hardware.
        """
        features = [
            wf.PyLinkFeatures(tx_keepalive_interval_ms=ka, track_data=node.track_data)
            for ka in keepalive
        ]
        # So that a node read over the management API names its links as the
        # scenario does. The router keeps the first 16 bytes.
        names = [interfaces[i].name or "" for i in range(len(trickle))]
        driver = wf.PyDriver(mac, trickle, features, names)
        driver.seed_session(self._session_entropy(node.name, boot))
        if node.track_data:
            driver.set_boot_epoch(boot + 1)
        if self._timing == "arrival":
            driver.pace_refloods([interfaces[i].speed for i in range(len(trickle))])
        self._install_credential(node, driver, keypair)
        return driver

    def _session_entropy(self, name: str, boot: int) -> bytes:
        """The 32 bytes `name`'s router seeds its nonce session with at boot
        `boot` (design 51 §4.4). Keyed on the run seed, so a run reproduces,
        and on the node and the boot count, so no two boots in a run share a
        session: a boot that reused one would repeat its challenge nonces."""
        return hashlib.sha256(f"{self._seed}:session:{name}:{boot}".encode()).digest()

    # --- identity ---------------------------------------------------------

    def _identity_for(self, node: Node) -> wf.PyKeypair | None:
        """The keypair `node` runs under, or `None` if it has no mesh identity
        at all (no credential declared, or no mesh to declare it against).

        Derived from the *issuing* mesh, so a foreign-mesh intruder gets an
        identity from its own root rather than ours.
        """
        credential = node.credential
        if credential is None or self._mesh is None:
            return None
        issuer = credential.mesh or self._mesh
        return issuer.keypair(node.name, credential.seed)

    def _install_credential(
        self, node: Node, driver: wf.PyDriver, keypair: wf.PyKeypair | None
    ) -> None:
        """Put `node`'s credential into its router before the run starts.

        The order matters: the epoch has to be pinned before any certificate
        is installed, because validity is judged in unix seconds while the
        driver counts monotonic milliseconds from zero. Skipping it leaves the
        auth clock at zero, which reads as "never set" and judges every
        window against the wrong time.
        """
        credential = node.credential
        if credential is None or self._mesh is None:
            return
        issuer = credential.mesh or self._mesh
        driver.set_epoch_unix(issuer.epoch_unix)
        driver.set_require_auth(credential.require_auth)
        if not credential.enrolled or keypair is None:
            return  # fail-closed: required to authenticate, holding nothing
        cert = issuer.enroll(
            keypair,
            valid_from_s=credential.valid_from_s,
            valid_until_s=credential.valid_until_s,
            claim_mac=credential.claim_mac,
        )
        driver.set_auth(keypair, cert, issuer.trust_anchor)

    @property
    def mesh(self) -> Mesh | None:
        """The root of trust this simulation's members are enrolled against,
        or `None` for an open, unauthenticated mesh."""
        return self._mesh

    def keypair(self, node: str) -> wf.PyKeypair | None:
        """`node`'s mesh identity, or `None` if it has none."""
        return self._states[node].keypair

    def revoke(
        self,
        node: str,
        *,
        effective_s: float = 0.0,
        notify: Sequence[str] | None = None,
    ) -> None:
        """Have the mesh root purge `node`, and hand the signed record to
        every other member — or, with `notify`, only to those members.

        Delivering it to each member directly models an operator pushing the
        revocation over the management API — which is what a real deployment
        does, because a node that has just been revoked is precisely the one
        you cannot rely on to flood the order that revokes it. Members
        re-flood it on their own OGMs from there, so `notify=["gateway"]`
        models the common case of an operator who can reach one node and
        leaves the mesh to carry the order to the rest; `knows_revoked` then
        says how far it has got.
        """
        if self._mesh is None:
            raise ValueError("no mesh: nothing to revoke against")
        targets = [name for name in self._states if name != node]
        if notify is not None:
            for name in notify:
                if name not in self._states:
                    raise KeyError(name)
                if name == node:
                    raise ValueError(f"cannot notify {node!r} of its own revocation")
            targets = list(notify)
        record = self._mesh.revoke(self.mac(node), effective_s=effective_s)
        self._revocation_bytes.setdefault(node, []).append(bytes(record))
        for name in targets:
            self._states[name].driver.ingest_revocation(record)

    def compromise(self, node: str) -> None:
        """Hand `node` to an attacker: from now on it runs firmware that
        discards any frame carrying a revocation of itself, so it never goes
        inert and keeps relaying and sending under its still-valid key.

        This is the captured-radio threat. An honest node that hears its own
        revocation stops (`auth_locked`); a stolen one has no reason to, and a
        scenario that let it would credit the mesh for an exclusion the
        attacker performed on themselves. Exclusion then has to come from the
        members alone, which is the claim worth measuring.

        The filter matches the record's exact wire bytes, which every frame
        re-flooding that record carries verbatim — so it needs no knowledge of
        the TVLV layout, and drops the whole frame the way firmware that
        refused to parse it would.
        """
        if node not in self._states:
            raise KeyError(node)
        self._compromised.add(node)

    def compromise_discards(self, node: str) -> int:
        """How many frames carrying its own revocation `node`'s attacker
        firmware has thrown away. A scenario crediting the members with an
        exclusion should check this is non-zero: if the filter never fired,
        the node may have honoured the order and excluded itself."""
        return self._compromise_discards.get(node, 0)

    def misbehave(self, node: str, insider: Insider, *, at_s: float = 0.0) -> None:
        """From `at_s`, have `node` withhold the frames `insider` drops, send
        late the ones it holds and junk the payloads it swaps (see
        `insider.py`). Its router runs unchanged and never learns of any of it. A held frame is lost if the node
        goes down before sending it. The behaviour is the firmware, so it survives a
        reboot. Of several calls for a node, the one with the latest `at_s`
        wins, whatever order they were made in (a tie goes to the later call).

        Only what the router emits is filtered — `inject` bypasses it."""
        if node not in self._states:
            raise KeyError(node)
        self.env.process(self._misbehave_proc(node, insider, at_s))

    def insider(self, node: str) -> Insider | None:
        """The misbehaviour `node`'s firmware applies right now, or `None`
        before its onset and for an honest node. An answer key built from the
        channel alone has to discount what this withholds (`ml/`'s oracle does).
        Raises `KeyError` for a node that is not in the simulation."""
        if node not in self._states:
            raise KeyError(node)
        entry = self._insiders.get(node)
        return None if entry is None else entry[0]

    def insider_drops(self, node: str) -> int:
        """How many frames `node`'s misbehaviour has withheld. A scenario
        blaming an outage on it should check this is non-zero."""
        return self._insider_drops.get(node, 0)

    def insider_delays(self, node: str) -> int:
        """How many frames `node`'s misbehaviour has held back, whether or not
        they were later sent."""
        return self._insider_delays.get(node, 0)

    def insider_junked(self, node: str) -> int:
        """How many data frames `node`'s misbehaviour has sent on with their
        payload swapped or stripped."""
        return self._insider_junked.get(node, 0)

    def insider_replayed(self, node: str) -> int:
        """How many recorded frames `replay` has had `node` send again."""
        return self._insider_replayed.get(node, 0)

    def replay(self, node: str, frame: bytes, *, at_s: float = 0.0) -> None:
        """At `at_s`, have the captured radio `node` send `frame`, one it
        recorded, to the same neighbour again.

        Unlike `inject`, the neighbour takes it: it leaves under `node`'s own
        address and, on an authenticated mesh, with a fresh replay counter
        proved with `node`'s own key. Everything inside, the end-to-end tag of
        a tracked frame included, is as it was recorded. The firmware numbers
        what the router sends afterwards past its replays, so they cost the
        node none of its own traffic. An `Insider` does not filter a replay.

        Only a directed mesh frame can be replayed, to a node `node` shares a
        link with (`ValueError`). It is not sent, nor counted in
        `insider_replayed`, while `node` is down or holds no key for that
        neighbour. A signed `node` that also sends one multicast to several
        next hops at once raises `NotImplementedError` when it next does."""
        state = self._states[node]
        kind = frame[forge.LINK_HEADER_LEN : forge.LINK_HEADER_LEN + 1]
        dst = self._mac_names.get(bytes(frame[:6]))
        if frame[12:14] != forge.BATMAN_ETHERTYPE.to_bytes(2, "big") or not kind:
            raise ValueError("not a mesh frame")
        for iface, link in state.interfaces.items():
            if dst is not None and dst != node and dst in link.endpoints:
                break
        else:
            raise ValueError(f"{node!r} shares no link with whom the frame is for")
        self.env.process(self._replay_proc(node, iface, link, frame, at_s))

    def knows_revoked(self, node: str, target: str) -> bool:
        """Whether `node` holds a revocation naming `target` right now."""
        return self._states[target].mac in self._states[node].driver.revoked_macs()

    def admitted(
        self, node: str, targets: Sequence[str] | None = None
    ) -> tuple[str, ...]:
        """Which of `targets` `node` has actually verified as mesh members —
        peers whose certificate it holds and checked against the trust anchor.

        This, not `route_via` or `reachable`, is the membership question.
        Route resolution falls back to the link-quality table, which is
        populated when a frame is *received*, before its signature is judged —
        so a node whose every OGM was rejected still resolves an egress
        interface. Nothing can be sent to it (the data plane has no pairwise
        key for an unverified peer, so the frame is dropped rather than sent
        in the clear), but the resolution is there, and reading it as
        membership would report an intruder as admitted.

        Empty for an unauthenticated node: with no mesh there is nothing to
        verify and no such thing as membership.
        """
        if targets is None:
            targets = [name for name in self._states if name != node]
        admitted = self._states[node].driver.neighbor_macs()
        return tuple(
            name
            for name in targets
            if name != node and self._states[name].mac in admitted
        )

    def has_route(self, src: str, dest: str | wf.PyMac) -> bool:
        """Whether `src` has actually *learned* a route to `dest` (a node name,
        or a raw `PyMac` for a destination that is not a node in this
        simulation — an address an attacker invented, say).

        Asks the originator table, which only a frame that passed
        verification writes to — unlike `route_via`, which resolves through
        link quality and so answers for rejected senders too.

        A *usable* route, not merely a discovered originator: on an
        authenticated mesh a path is recorded before its next hop has proven
        itself, and cannot carry traffic until it has. Asking only whether the
        record exists would call an attacker's re-flood a route, since
        discovery is exactly the part an outsider can still drive.
        """
        mac = dest if isinstance(dest, wf.PyMac) else self._states[dest].mac
        return any(
            record.originator == mac and record.best_next_hop is not None
            for record in self._states[src].driver.originator_table()
        )

    def tq_to(self, src: str, dest: str) -> int | None:
        """`src`'s end-to-end transmission quality (0..=255) toward `dest` —
        the metric its route was selected by — or `None` when it has no
        usable path.

        The multi-hop counterpart to `link_quality`, which measures one
        physical hop. BATMAN charges every hop `saturating_sub(10)` and then
        clamps the result by the receiving node's own measurement of the link
        it arrived over (`batman::engine`), so this falls with both distance
        in hops and the worst link along the way — and a chain deeper than
        ~25 perfect hops reads 0 however good every link in it is.

        `None` and `0` are different answers, and a depth study needs both
        kept apart: `None` is "no route", while `0` is a route whose metric
        has bottomed out. A saturated path still forwards traffic; what it
        has lost is the ability to be compared against another one, since
        every path past the floor reads the same.
        """
        mac = self._states[dest].mac
        for record in self._states[src].driver.originator_table():
            if record.originator == mac and record.best_next_hop is not None:
                return record.max_tq
        return None

    # --- red team ---------------------------------------------------------

    def wiretap(
        self,
        link: str,
        *,
        at: Adversary | None = None,
        on_hear: Callable[[CapturedFrame], None] | None = None,
    ) -> Wiretap:
        """Attach a passive listener to `link` and return it. Every frame
        transmitted on that link from now on is recorded verbatim.

        With `at`, only what an adversary at that position receives is
        recorded and the rest is counted in `Wiretap.missed`: each frame
        crosses the link's channel from the transmitter to the listener, and
        must survive jammers there and, on a contended link, whatever overlaps
        it there. A wired link (`PerfectWire`) has no position to listen from
        and raises `ValueError`, as does reusing an adversary's name for a
        different one or tapping one link twice with it.

        `on_hear` is the adversary's policy: it is called with each frame the
        adversary receives, at the moment it has it, which is after the
        frame's airtime on a contended link and after the channel's latency.
        (`Wiretap.frames` may list it earlier.) It may act through the
        simulation, e.g. `inject` an answer, and sees the time as
        `sim.env.now`. It needs `at` (`ValueError`): a tap with no position
        would give a policy knowledge no radio has. On a link with neither a
        `Medium` nor latency an answer arrives in the same instant, so two
        policies that answer each other's frames never let time advance.

        There is no node behind this and nothing for a router to reject: a
        shared medium is audible to anyone in range. A wiretap that reads
        application payloads has therefore *confirmed* wayfinder's threat
        model rather than broken it — authenticity and segregation are what
        the mesh provides, and confidentiality is left to the layer above.
        """
        target = self._link_named(link)
        if on_hear is not None and at is None:
            raise ValueError("on_hear needs a listener with a position: pass at=")
        tap = Wiretap(link=link, at=at)
        if at is None:
            self._taps.setdefault(link, []).append(tap)
            return tap
        wired = isinstance(target.channel, PerfectWire)
        if wired:
            raise ValueError(f"link {link!r} is a wire: nothing to overhear")
        listeners = self._listeners.setdefault(link, [])
        self._gained(self._link_named(link), at.antenna_gain_db)
        self._claim_adversary(at)
        if any(each.tap.at == at for each in listeners):
            raise ValueError(f"adversary {at.name!r} already taps {link!r}")
        rng = Random(f"{self._seed}:listener:{at.name}:{link}")
        listeners.append(_Listener(tap, at.mobility, rng, on_hear=on_hear))
        return tap

    def every(
        self, period_s: float, action: Callable[[], None], *, start_s: float = 0.0
    ) -> None:
        """Call `action` at `start_s` (or now, if that has passed) and every
        `period_s` after, for as long as the simulation runs: the timer half
        of an adversary's policy, for what it does without being prompted by
        a frame (see `wiretap`'s `on_hear` for the other half)."""
        if not 0.0 < period_s < math.inf:
            raise ValueError("period_s must be positive and finite")
        self.env.process(self._every_proc(period_s, action, start_s))

    def _claim_adversary(self, adversary: Adversary) -> None:
        """A name identifies one adversary: it seeds that one's streams."""
        if self._adversaries.setdefault(adversary.name, adversary) != adversary:
            raise ValueError(f"adversary name {adversary.name!r} is already in use")

    def _check_source(self, src: str | Adversary, link: str | None) -> None:
        """Refuse a source that cannot transmit on `link`."""
        if isinstance(src, Adversary):
            if link is None:
                raise ValueError("an adversary must name the link it transmits on")
            wired = isinstance(self._link_named(link).channel, PerfectWire)
            if wired:
                raise ValueError(f"link {link!r} is a wire: nothing to transmit into")
            if src.limited and self._link_named(link).medium is None:
                raise ValueError(
                    f"link {link!r} has no medium: no airtime to bound {src.name!r} by"
                )
            self._gained(self._link_named(link), src.tx_gain_db)
            self._claim_adversary(src)
            return
        if src not in self._states:
            raise KeyError(src)
        if link is not None and not any(
            existing.name == link for existing in self._states[src].interfaces.values()
        ):
            raise KeyError(f"node {src!r} has no link named {link!r}")

    def _gained(self, link: Link, gain_db: float) -> Channel:
        """`link`'s channel with an adversary's gain on it (`with_gain`)."""
        if gain_db == 0.0:
            return link.channel
        # Cached: a `TerrainMasked` memoizes its geometry per instance.
        key = (id(link), gain_db)
        channel = self._gained_channels.get(key)
        if channel is None:
            channel = self._gained_channels[key] = with_gain(link.channel, gain_db)
        return channel

    def _link_named(self, name: str) -> Link:
        for link in self._links:
            if link.name == name:
                return link
        raise KeyError(f"no link named {name!r}")

    def inject(
        self,
        src: str | Adversary,
        frame: bytes,
        *,
        at_s: float = 0.0,
        link: str | None = None,
    ) -> None:
        """Put raw `frame` bytes on the medium from `src` at `at_s`, bypassing
        `src`'s own router entirely.

        This is the attacker primitive. `Simulation.send` asks a node's
        routing stack to deliver a payload; `inject` asks nothing of anyone —
        the bytes go through the same channel model (loss, latency, signal
        metrics) a legitimate frame crosses and land in the receiver's `push_rx`
        exactly as if a radio had produced them. Whatever `src` MAC the frame
        claims is what receivers see; nothing checks it against `src`.

        `link` names which of `src`'s links to transmit on, defaulting to all
        of them — a node with several radios shouting on every one.

        `src` may instead be an `Adversary`, which is no node and belongs to no
        link: the frame leaves from its position into `link`, which it must
        name, and every member is judged by the link's channel from there, with
        its jammers. It transmits with the members' radio plus its own
        `extra_tx_power_db` and `antenna_gain_db`. On a `Medium` link the frame
        takes its airtime and collides like any other; the adversary sends its
        own one at a time, ignores the link's duty cycle, and cannot listen
        while sending. Its own `duty_cycle` and `energy_budget_mj` bound it,
        and need a `Medium` link (`ValueError` otherwise).
        Its draws are its own. A wired link raises `ValueError`.
        """
        self._check_source(src, link)
        self.env.process(self._inject_proc(src, frame, at_s, link))

    def flood(
        self,
        src: str | Adversary,
        frame: Callable[[], bytes],
        *,
        rate_hz: float,
        start_s: float,
        duration_s: float,
        link: str | None = None,
    ) -> None:
        """Blast `frame()` from `src` at `rate_hz` for `duration_s`, starting
        at `start_s` — a sustained storm rather than a single injected frame.
        `src` and `link` are as for `inject`.

        `frame` is called per transmission rather than taken as fixed bytes,
        so a flood can vary its sequence numbers (or its claimed identity) the
        way a real one would, instead of emitting one frame the mesh's
        deduplication would collapse into nothing.

        What this measures is not whether the frames are accepted — a forged
        frame is rejected whether it arrives once or ten thousand times — but
        what the *cost of rejecting them* does to a mesh that must keep
        routing while it happens.
        """
        if rate_hz <= 0:
            raise ValueError("rate_hz must be positive")
        self._check_source(src, link)
        self.env.process(
            self._flood_proc(src, frame, rate_hz, start_s, duration_s, link)
        )

    def wormhole(
        self,
        a: str,
        b: str,
        *,
        passes: FramePredicate | None = None,
        latency_ms: float = 0.0,
        at_s: float = 0.0,
        until_s: float | None = None,
    ) -> Wormhole:
        """Tunnel frames between the radios of nodes `a` and `b` from `at_s`
        until `until_s` (see `wayfinder_sim.wormhole`).

        Every frame the channel delivers to one end is re-emitted, byte for
        byte, on all of the other end's links `latency_ms` later, unless
        `passes` refuses it. The tunnel itself is out of band: it costs no
        airtime and loses nothing. The returned record counts what it carried.

        The two ends must not share a link, which would make the tunnel feed
        itself, and a node can be an end of only one wormhole.
        """
        ends = [self._states[a], self._states[b]]
        links = [{link.name for link in end.interfaces.values()} for end in ends]
        if a == b or links[0] & links[1]:
            raise ValueError(f"{a!r} and {b!r} are already in earshot")
        if a in self._wormholes or b in self._wormholes:
            raise ValueError(f"{a!r} or {b!r} already ends a wormhole")
        tunnel = Wormhole(a, b, passes, latency_ms, at_s, until_s)
        self._wormholes[a] = self._wormholes[b] = tunnel
        return tunnel

    # --- failures ---------------------------------------------------------

    def fail_node(
        self, node: str, *, at_s: float, recover_s: float | None = None
    ) -> None:
        """Power `node` off at `at_s` and, if `recover_s` is given, back on
        then.

        Off means off: it neither ticks nor transmits, and a frame addressed
        to it is lost on the air. Coming back is a *reboot* rather than a
        resume — the node gets a fresh router (same address, same credential)
        that has to relearn the mesh from nothing, which is what a power-cycled
        board does and what makes recovery time worth measuring at all.
        """
        if node not in self._states:
            raise KeyError(node)
        self._claim_window(("node", node), at_s, recover_s)
        self.env.process(self._fail_node_proc(node, at_s, recover_s))

    def fail_link(
        self, link: str, *, at_s: float, recover_s: float | None = None
    ) -> None:
        """Cut `link` at `at_s` (every frame on it is lost) and, if
        `recover_s` is given, restore it then. A cable pulled or a radio
        blocked, with both ends still running."""
        if not any(existing.name == link for existing in self._links):
            raise KeyError(f"no link named {link!r}")
        self._claim_window(("link", link), at_s, recover_s)
        self.env.process(self._fail_link_proc(link, at_s, recover_s))

    def _claim_window(
        self, key: tuple[str, str], at_s: float, recover_s: float | None
    ) -> None:
        """Record a failure window, refusing one that overlaps another for the
        same node or link: the first recovery would bring it back while the
        later window still wants it down."""
        if recover_s is not None and recover_s <= at_s:
            raise ValueError(f"recover_s={recover_s} must be after at_s={at_s}")
        end = float("inf") if recover_s is None else recover_s
        for start, stop in self._failure_windows.setdefault(key, []):
            if at_s < stop and start < end:
                raise ValueError(
                    f"{key[0]} {key[1]!r}: failure window [{at_s}, {recover_s}) overlaps "
                    f"[{start}, {stop if stop != float('inf') else None})"
                )
        self._failure_windows[key].append((at_s, end))

    def is_up(self, node: str) -> bool:
        """Whether `node` is powered on right now."""
        return self._states[node].up

    def tx_frames(self, node: str) -> int:
        """Frames `node`'s router has put on the air so far, across every
        interface — control and data alike. Survives a reboot (it counts the
        node's radio, not one router's lifetime); injected frames are not
        counted, since no router sent them."""
        return self._states[node].tx_frames

    def tx_bytes(self, node: str) -> int:
        """Total size of the frames counted by `tx_frames`."""
        return self._states[node].tx_bytes

    def tune(self, node: str, link: str, band: Band, *, settle_s: float = 0.0) -> None:
        """Move `node`'s radio on `link` to `band`, from now on.

        Members of one link on different channels neither hear nor collide
        with each other, and a jammer counts against the channel the receiver
        is on. Channels match only when equal: overlapping bands are the
        caller's mistake to avoid, not modelled. Whatever the radio was
        receiving is lost, and for `settle_s` it hears nothing and holds what
        it has to send. A frame already on the air finishes on the old
        channel. An adversary's own frames (`inject`, `flood`) still go out on
        the link's own channel, and a `Wiretap` hears every channel.

        `ValueError` if `node` is not on `link`, or if `link` has no `Medium`:
        only a contended link's frames last long enough to be cut."""
        validate_band(band, f"tune {node!r}")
        if not 0.0 <= settle_s < math.inf:
            raise ValueError(f"settle_s={settle_s} is not a finite time >= 0")
        target = self._link_named(link)
        if node not in target.endpoints:
            raise ValueError(f"{node!r} is not on link {link!r}")
        if target.medium is None:
            raise ValueError(f"link {link!r} has no medium: nothing to retune")
        self._tunings[(node, link)] = _Tuning(band, self.env.now + settle_s * 1000.0)
        # What was on the old channel does not interfere on the new one. Each
        # reception cut short still ends, and is counted, in its own process.
        radio = self._radio(node, target)
        radio.receptions.clear()
        radio.busy.clear()

    def band_of(self, node: str, link: str) -> Band | None:
        """The channel `node`'s radio on `link` is on now: where `tune` put
        it, else the link's own (`Link.band_at`)."""
        return self._band_on(node, self._link_named(link), self.env.now / 1000.0)

    def _band_on(self, node: str, link: Link, t_s: float) -> Band | None:
        tuning = self._tunings.get((node, link.name or ""))
        return link.band_at(t_s) if tuning is None else tuning.band

    def on_frame(self, node: str, hook: FrameHook) -> None:
        """Show `hook` every frame that reaches `node`, before its router. It
        returns whether it consumed the frame, which then goes no further:
        how a scenario runs a protocol of its own beside the router's."""
        if node not in self._states:
            raise KeyError(node)
        self._frame_hooks.setdefault(node, []).append(hook)

    def on_local(self, node: str, hook: LocalHook) -> None:
        """Show `hook` every payload `node`'s router delivers to its host, as
        it arrives. It returns whether it consumed the payload, which then
        never surfaces through `poll_local`: how a scenario runs something on
        the host, such as `gateway.JoinedMeshes`. A `stream`'s own packets go
        to their flow and are not shown."""
        if node not in self._states:
            raise KeyError(node)
        self._local_hooks.setdefault(node, []).append(hook)

    def add_jammer(self, jammer: Jammer | ReactiveJammer) -> None:
        """Switch on `jammer` (see `interference.py`): from now on every
        reception on the links it reaches must beat its power by the capture
        margin. A `ReactiveJammer` also listens on those links, hearing each
        frame through the link's channel from the transmitter to its own
        position; it holds its bursts, so one that has fired already (in
        another simulation) raises `ValueError`."""
        if isinstance(jammer, ReactiveJammer):
            if jammer.bursts:
                raise ValueError(
                    f"reactive jammer {jammer.name!r} has already fired; "
                    "build a fresh one for each simulation"
                )
            rng = Random(f"{self._seed}:reactive:{jammer.name}")
            self._reactive[id(jammer)] = (jammer, rng)
        if jammer.links is not None:
            known = {link.name for link in self._links}
            for name in jammer.links:
                if name not in known:
                    raise KeyError(f"no link named {name!r}")
        self._jammers.append(jammer)

    def jam(
        self,
        adversary: Adversary,
        *,
        power_dbm: float,
        start_s: float = 0.0,
        duration_s: float | None = None,
        links: Sequence[str] | None = None,
        freq_hz: float = 2.4e9,
        band: Band | None = None,
        reactive: Reaction | None = None,
        pulse: tuple[float, float] | None = None,
    ) -> None:
        """Have `adversary` radiate noise at `power_dbm` (plus its
        `antenna_gain_db`) from `start_s` for `duration_s` (`None`: for the
        rest of the run), on `links` (`None`: all of them).

        This is `add_jammer` with an owner. The noise leaves from the
        adversary's position and spreads as a `Jammer`'s does, by free-space
        loss at `freq_hz`, and with a `band` (which must hold `freq_hz`) is
        spread evenly over it, so a link takes in only the share inside its
        own band (`interference.in_band_fraction`). Its time on is priced at
        `tx_mw` against the same `energy_budget_mj` its frames spend, and the
        jammer goes off the moment that runs out. `adversary_stats(...).jam_s`
        is the time it has spent jamming. It cannot hear through its own
        noise, so its wiretaps on those links miss what overlaps it.

        With a `reactive` `Reaction` the window is when it listens, not when
        it radiates: it fields a `ReactiveJammer`, keyed up by each frame it
        hears on those links (through its `antenna_gain_db`, which counts
        against `sense_dbm`), and only its bursts are time on the air, in
        `jam_s` and against its budget. A burst its budget cannot pay for
        whole is not fired, as a frame it cannot afford whole is not sent;
        what is left still pays for frames.

        With a `pulse` of `(period_s, on_s)` it radiates for the first `on_s`
        of every `period_s`, counted from `start_s`, as a pulsed `Jammer`
        does. Only its time on is spent: it is what `jam_s` counts and what
        the budget pays for, so a budget lasts `period_s / on_s` times the
        wall time it would last jamming continuously, and the jammer goes off
        the moment it runs out, mid-pulse if need be. A reactive jammer's time
        on follows the frames it hears, so `pulse` with `reactive` raises
        `ValueError`.

        An adversary with a `duty_cycle` below 1 may jam only in pulses that
        keep within it, `on_s / period_s <= duty_cycle`: the same off-time
        after each burst a `Medium` imposes after a frame (`on_s` on, then at
        least `on_s * (1 / duty_cycle - 1)` off). Continuous or reactive
        jamming, or a denser pulse, raises `ValueError`. Frames it sends
        between pulses keep their own off-time; pulses and frames are not
        spaced against each other. The duty cycle is kept within a window, not
        between windows: each window's pulses are phased from its own
        `start_s`, so windows placed back to back can put two bursts together
        with no off-time between them. One adversary has one jamming radio,
        so overlapping windows raise `ValueError`, and an unknown link raises
        `KeyError`. A negative
        `start_s` raises `ValueError`: the run starts at 0, and a window
        opening before it would count jamming time that never happened.
        """
        if start_s < 0.0:
            raise ValueError("start_s must not be negative")
        if duration_s is not None and not 0.0 < duration_s:
            raise ValueError("duration_s must be positive")
        if pulse is not None and reactive is not None:
            raise ValueError(
                f"adversary {adversary.name!r}: a reactive jammer cannot pulse"
            )
        if adversary.duty_cycle < 1.0:
            if pulse is None:
                raise ValueError(
                    f"adversary {adversary.name!r}: with a duty_cycle below 1 it "
                    "can only jam in pulses"
                )
            period_s, on_s = pulse
            # Relative slack, so a pulse exactly at the duty cycle is admitted
            # though `duty_cycle * period_s` rounds below it in binary.
            if on_s > adversary.duty_cycle * period_s * (1.0 + 1e-9):
                raise ValueError(
                    f"adversary {adversary.name!r}: pulse {pulse} is on for more "
                    f"than its duty_cycle {adversary.duty_cycle}"
                )
        end_s = math.inf if duration_s is None else start_s + duration_s
        windows = self._jams.get(adversary.name, [])
        for other_start, other_end, _ in windows:
            if start_s < other_end and other_start < end_s:
                raise ValueError(f"adversary {adversary.name!r} already jams then")
        active = None if start_s <= 0.0 and duration_s is None else (start_s, end_s)
        jammer: Jammer | ReactiveJammer
        if reactive is None:
            jammer = Jammer(
                adversary.name,
                adversary.mobility,
                power_dbm + adversary.antenna_gain_db,
                freq_hz=freq_hz,
                links=None if links is None else tuple(links),
                active=active,
                pulse=pulse,
                band=band,
            )
        else:
            jammer = ReactiveJammer(
                adversary.name,
                adversary.mobility,
                power_dbm + adversary.antenna_gain_db,
                freq_hz=freq_hz,
                links=None if links is None else tuple(links),
                active=active,
                sense_dbm=reactive.sense_dbm,
                reaction_s=reactive.reaction_s,
                hold_s=reactive.hold_s,
                band=band,
            )
        for name in jammer.links or ():
            self._link_named(name)
        self._claim_adversary(adversary)
        self.add_jammer(jammer)
        window = [start_s, end_s, jammer]
        self._jams.setdefault(adversary.name, []).append(window)
        if isinstance(jammer, ReactiveJammer):
            # Its bursts are paid for as they are fired, in `_react`.
            self._reactive_owner[id(jammer)] = adversary
        elif adversary.energy_budget_mj is not None:
            self.env.process(self._jam_budget_proc(adversary, window))

    def _jam_s(self, adversary: Adversary, *, committed: bool = False) -> float:
        """Time `adversary` has spent jamming so far. A reactive window counts
        only its bursts, and with `committed` each burst already fired counts
        whole, even the part still to come."""
        now_s = self.env.now / 1000.0
        total = 0.0
        for start_s, end_s, jammer in self._jams.get(adversary.name, []):
            if isinstance(jammer, ReactiveJammer):
                total += jammer.on_time_s(0.0, math.inf if committed else now_s)
            elif now_s > start_s:
                total += jammer.on_time_s(start_s, min(now_s, end_s))
        return total

    def _adversary_spent_s(self, adversary: Adversary) -> float:
        """Time `adversary` has spent transmitting, frames and noise alike,
        which is what its energy budget is spent on. A reactive burst already
        fired is spent whole, even the part still to come: it is committed."""
        return self._adversary_stats[adversary.name].tx_airtime_s + self._jam_s(
            adversary, committed=True
        )

    def _jam_budget_proc(self, adversary: Adversary, window: list):
        """Switch `window`'s jammer off when `adversary`'s budget runs out.
        Frames sent meanwhile spend it too, and wake it to re-read the
        deadline."""
        assert adversary.energy_budget_mj is not None and adversary.tx_mw is not None
        yield from self._wait_until(window[0])
        while True:
            now_s = self.env.now / 1000.0
            if now_s >= window[1]:
                return
            spent_mj = self._adversary_spent_s(adversary) * adversary.tx_mw
            left_s = (adversary.energy_budget_mj - spent_mj) / adversary.tx_mw
            if left_s <= 1e-9 * max(1.0, now_s):
                self._cut_jam(window, now_s)
                return
            spent = self._spent_events.get(adversary.name)
            if spent is None:
                spent = self._spent_events[adversary.name] = self.env.event()
            # `left_s` is time on; a pulsed jammer takes longer to spend it.
            out_s = window[2].when_on_for(now_s, left_s)
            yield self.env.timeout((min(out_s, window[1]) - now_s) * 1000.0) | spent

    def _cut_jam(self, window: list, end_s: float) -> None:
        """End `window` at `end_s`, switching its jammer off from then."""
        old = window[2]
        index = next(i for i, j in enumerate(self._jammers) if j is old)
        window[1] = end_s
        if end_s <= window[0]:
            del self._jammers[index]
            return
        window[2] = self._jammers[index] = dataclasses.replace(
            old, active=(window[0], end_s)
        )

    def _react(
        self,
        link: Link,
        tx_pos: Vec3,
        t_s: float,
        sender: Adversary | None,
        band: Band | None,
    ) -> None:
        """Let every reactive jammer listening on `link` hear a frame starting
        from `tx_pos` on `band` now. Called as the frame goes on the air, before any
        reception of it is judged, so the burst it sets off counts against it
        on a contended link."""
        if not self._reactive:
            return
        channel = self._gained(link, sender.tx_gain_db if sender else 0.0)
        for jammer, rng in self._reactive.values():
            if not jammer.reaches(link.name or ""):
                continue
            if jammer.in_band_fraction(band) == 0.0:
                continue  # it listens off the frame's band
            sample = channel.evaluate(tx_pos, jammer.mobility.position(t_s), t_s, rng)
            rssi = sample.metrics.rssi_dbm
            if rssi is None:
                # A channel with no RSSI (`PerfectWire`) is one jamming is not
                # modelled on: its bursts could never deny a frame, so it does
                # not hear there and radiates nothing.
                continue
            owner = self._reactive_owner.get(id(jammer))
            if owner is None:
                # A bare jammer has no owner whose frames it could know as
                # its own, so it hears an adversary's injections too.
                jammer.hear(t_s, float(rssi))
                continue
            if sender == owner:
                # Its own injection: like its wiretaps, an adversary's jammer
                # skips what it sent itself rather than denying (and paying
                # for) it.
                continue
            jammer.hear(
                t_s,
                float(rssi) + owner.antenna_gain_db,
                lambda burst_s, owner=owner: owner.can_afford(
                    self._adversary_spent_s(owner) + burst_s
                ),
            )

    def interference_dbm(self, node: str) -> float | None:
        """Total in-band power of the jammers active right now at `node`'s
        position, or `None` when none is. Each jammer counts with the
        largest share of its power any of `node`'s links it reaches takes in
        (`Jammer.in_band_fraction`), so one entirely off their bands counts
        for nothing."""
        t_s = self.env.now / 1000.0
        pos = self.position(node)
        links = list(self._states[node].interfaces.values())
        levels = []
        for j in self._jammers:
            if not j.is_active(t_s):
                continue
            share = max(
                (
                    j.in_band_fraction(self._band_on(node, link, t_s))
                    for link in links
                    if j.reaches(link.name or "")
                ),
                default=0.0,
            )
            if share > 0.0:
                levels.append(j.received_dbm(pos, t_s) + 10.0 * math.log10(share))
        return sum_dbm(levels)

    def _jamming_mw(
        self,
        link: Link,
        rx: Vec3,
        start_s: float,
        end_s: float,
        tuning: _Tuning | None = None,
    ) -> float:
        """Summed in-band power, in mW, of jammers reaching `link` and
        transmitting at some point in `[start_s, end_s]`, arriving at `rx`:
        each jammer's power times the share of it inside the band `link` is
        on at `start_s` (a frame stays on the channel it started on), or the
        one a receiver was tuned to (`tuning`)."""
        band = link.band_at(start_s) if tuning is None else tuning.band
        return sum(
            10.0 ** (j.received_dbm(rx, start_s) / 10.0) * j.in_band_fraction(band)
            for j in self._jammers
            if j.reaches(link.name or "") and j.overlaps(start_s, end_s)
        )

    def radio_stats(self, node: str, *, link: str | None = None) -> RadioStats:
        """What `node`'s radios have done on contended (`Link.medium`) links:
        airtime, frames, and every way a reception was lost (`jammed` counts
        on any link). A snapshot: subtract two for what happened between.

        A node has one radio per link, so its total can hold more airtime
        than the time simulated without any one link being busy. With `link`
        it is that link's radio alone, and the endpoints' `tx_airtime_s` over
        the elapsed time is the link's offered load: near or above 1, the
        link is saturated, and a half-duplex radio loses most of what it is
        sent (#340). `KeyError` for an unknown link, `ValueError` for one
        `node` is not on."""
        if link is not None:
            if node not in self._link_named(link).endpoints:
                raise ValueError(f"{node!r} is not on link {link!r}")
            return dataclasses.replace(self._stats(node, link))
        return self._node_stats(node)

    def _stats(self, node: str, link: str) -> RadioStats:
        """The live counters of `node`'s radio on the link named `link`."""
        key = (node, link)
        stats = self._radio_stats.get(key)
        if stats is None:
            stats = self._radio_stats[key] = RadioStats()
        return stats

    def _node_stats(self, node: str) -> RadioStats:
        """`node`'s counters summed over its links: a fresh object."""
        if node not in self._states:
            raise KeyError(node)
        total = RadioStats()
        for (owner, _), stats in self._radio_stats.items():
            if owner == node:
                total = total + stats
        return total

    def adversary_stats(self, adversary: Adversary) -> RadioStats:
        """What `adversary` has transmitted, over every link: `tx_frames`, and
        on contended links `tx_airtime_s`, `duty_wait_s`, `queue_drops`,
        `budget_drops` and `outage_losses` (frames queued on a link that was
        then cut), and `jam_s` on any link. The receive counters stay
        zero; what it hears is in its `Wiretap`s. A snapshot."""
        if self._adversaries.get(adversary.name) != adversary:
            raise KeyError(f"unknown adversary {adversary.name!r}")
        return dataclasses.replace(
            self._adversary_stats[adversary.name], jam_s=self._jam_s(adversary)
        )

    def energy_mj(self, node: str, model: EnergyModel) -> float:
        """Energy `node`'s radios have used so far under `model`, from its
        transmit, receive and idle time on contended links."""
        return model.energy_mj(self.env.now / 1000.0, self._node_stats(node))

    def average_power_mw(self, node: str, model: EnergyModel) -> float:
        """`energy_mj` averaged over the time simulated so far."""
        elapsed_s = self.env.now / 1000.0
        return self.energy_mj(node, model) / elapsed_s if elapsed_s > 0 else 0.0

    def is_link_up(self, link: str) -> bool:
        """Whether `link` is carrying frames right now."""
        return link not in self._down_links

    # --- traffic -----------------------------------------------------------

    def stream(
        self,
        src: str,
        dest: str,
        *,
        rate_hz: float,
        start_s: float,
        duration_s: float,
        payload_bytes: int = MARK_BYTES,
        burst: int = 1,
    ) -> Flow:
        """Send numbered packets from `src` to `dest` at `rate_hz` for
        `duration_s` from `start_s`, and return the `Flow` recording what
        arrived. Stream packets are consumed by their flow and never surface
        through `poll_local`.

        Each packet is `payload_bytes` long, its mark padded with zeros; the
        default is the bare mark (`traffic.MARK_BYTES`, 12 bytes). `burst`
        packets leave together at each of the `rate_hz` instants, the way a
        camera hands over a video frame's packets at once, so the flow sends
        `burst * rate_hz` packets a second. A packet too large for a link is
        the router's to fragment or drop, as a host's would be."""
        for name in (src, dest):
            if name not in self._states:
                raise KeyError(name)
        if rate_hz <= 0:
            raise ValueError("rate_hz must be positive")
        if payload_bytes < MARK_BYTES:
            raise ValueError(f"payload_bytes must be at least {MARK_BYTES}")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        flow = self.open_flow(src, dest)
        self.env.process(
            self._stream_proc(flow, rate_hz, start_s, duration_s, payload_bytes, burst)
        )
        return flow

    def open_flow(self, src: str, dest: str) -> Flow:
        """A `Flow` for packets the caller sends itself, for a protocol of its
        own over the mesh. It records each one sent and received, and carries
        `traffic.encode_payload`'s mark in it, by which the simulation traces
        the packet's hops as it does a `stream`'s."""
        flow = Flow(src=src, dest=dest, flow_id=len(self._flows))
        self._flows.append(flow)
        return flow

    @property
    def flows(self) -> tuple[Flow, ...]:
        """Every stream started with `stream`, in the order it was started."""
        return tuple(self._flows)

    # --- probe-facing introspection -----------------------------------

    @property
    def node_names(self) -> tuple[str, ...]:
        """Every node's name, in the order they were declared."""
        return tuple(self._states)

    @property
    def links(self) -> tuple[Link, ...]:
        """Every link, in the order they were declared."""
        return tuple(self._links)

    @property
    def seed(self) -> int:
        """The seed this simulation was built with."""
        return self._seed

    @property
    def timing(self) -> str:
        """When a node puts a frame on the air: `"tick"` or `"arrival"`
        (see `__init__`)."""
        return self._timing

    def driver(self, node: str) -> wf.PyDriver:
        """`node`'s underlying router.

        Exposed for callers that read routing state directly rather than
        through `route_via` — feature extraction for the learned-routing
        pipeline needs the originator and link-quality tables, not just the
        resolved egress. Read-only in practice: mutating the returned driver
        would desynchronise it from the SimPy schedule driving it.
        """
        return self._states[node].driver

    def mac(self, node: str) -> wf.PyMac:
        """`node`'s mesh identifier, whether explicit or auto-derived."""
        return self._states[node].mac

    def node_for_mac(self, mac: wf.PyMac) -> str | None:
        """The node owning `mac`, or `None` if no node in this simulation
        does — the inverse of `mac`, since router state is keyed by identifier
        while scenarios and topology are written in names."""
        for name, state in self._states.items():
            if state.mac == mac:
                return name
        return None

    def position(self, node: str) -> Vec3:
        """`node`'s world position at the current simulation time."""
        state = self._states[node]
        return state.node.mobility.position(self.env.now / 1000.0)

    def distance(self, a: str, b: str) -> float:
        """Straight-line distance between `a` and `b` right now."""
        return self.position(a).distance_to(self.position(b))

    def egress_interface(self, src: str, dest: str) -> wf.PyEgressInterface | None:
        """`src`'s currently resolved egress interface(s) toward `dest`, or
        `None` if unroutable — see `wf.PyDriver.get_egress_interface`."""
        return self._states[src].driver.get_egress_interface(self._states[dest].mac)

    def route_via(self, src: str, dest: str) -> str | None:
        """Name of the `Link` `src` currently forwards toward `dest` on, or
        `None` if unroutable. `"*"` in the (rare, for a specific unicast
        dest) case a route resolves to every interface at once."""
        egress = self.egress_interface(src, dest)
        if egress is None:
            return None
        if egress.all or egress.interface is None:
            return "*"
        return self._states[src].interfaces[egress.interface].name

    def next_hop(self, src: str, dest: str) -> str | None:
        """The neighbour `src` forwards toward `dest` through, by name, or
        `None` with no usable route. On a shared segment every route leaves
        by the same link, so this — not `route_via` — is what says which
        relay is carrying the traffic."""
        mac = self._states[dest].mac
        for record in self._states[src].driver.originator_table():
            if record.originator == mac and record.best_next_hop is not None:
                return self.node_for_mac(record.best_next_hop)
        return None

    def route_path(self, src: str, dest: str) -> tuple[str, ...] | None:
        """The whole path `src`'s traffic to `dest` takes right now, hop by
        hop through each relay's *own* next-hop choice, or `None` if it breaks
        anywhere (a hop with no route, or a forwarding loop).

        Each hop's choice is that node's, not `src`'s: BATMAN routes hop by
        hop, so this is the path a packet would actually walk."""
        path = [src]
        while path[-1] != dest:
            hop = self.next_hop(path[-1], dest)
            if hop is None or hop in path:
                return None
            path.append(hop)
        return tuple(path)

    def link_quality(self, src: str, neighbor: str) -> float | None:
        """`src`'s own estimate of the link it hears `neighbor` on — the EWMA
        over frames received directly from it — or `None` if `src` has no
        live record for it at all.

        The neighbour-table question, as distinct from `route_via`'s
        forwarding one. A link can be perfectly alive while the route ignores
        it (a better path exists, or the end-to-end quality through it is too
        weak to be chosen), and a study that can only ask where traffic goes
        reads every such link as absent. `None` is the real "not in contact"
        answer: the record is dropped once `src` stops hearing `neighbor`.

        Where the two are joined by more than one link, this is the best of
        them — the one the router would use.
        """
        mac = self._states[neighbor].mac
        # Unmeasurable rows (`ewma_quality is None`) are dropped rather than
        # compared: `None` means the link never carried a physical-layer
        # measurement, which is missing data, not a quality of zero. Keeping
        # them would also make `max` raise on a pair joined by two such links.
        qualities = [
            record.ewma_quality
            for record in self._states[src].driver.link_quality_records()
            if record.neighbor == mac and record.ewma_quality is not None
        ]
        return max(qualities) if qualities else None

    def link_age_ms(self, src: str, neighbor: str) -> float | None:
        """How long since `src` last heard `neighbor` directly, in
        milliseconds, or `None` if it has no direct-path record for it at all.

        The companion to `link_quality`, and the one that can say a link has
        *stopped*. Quality is an EWMA over frames that arrived, so it holds
        its last value indefinitely once they stop arriving — a hop nothing
        has crossed for half a minute still reports the quality it had when
        it was working. Only the timestamp moves.

        Direct-path only: a destination reached through someone else has no
        link age here, however fresh the route to it is.
        """
        mac = self._states[neighbor].mac
        for record in self._states[src].driver.originator_table():
            if record.originator != mac:
                continue
            # The path whose next hop *is* the destination: the frames `src`
            # received from `neighbor` itself, not ones it relayed.
            heard = [p.last_heard_ms for p in record.paths if p.neighbor == mac]
            if heard:
                return self.env.now - max(heard)
        return None

    def reachable(
        self, src: str, targets: Sequence[str] | None = None
    ) -> tuple[str, ...]:
        """Which of `targets` `src` currently has *any* route to, in the order
        given (default: every other node, in declaration order).

        The set form of `route_via`, for the coverage question a mobility
        study actually asks: not "which link does this node forward on" but
        "is it in touch with anything at all". Pass `targets` to narrow that
        to the nodes that count — typically the ground relays with backhaul,
        since being routable only via another airborne node is not the same
        as being connected.

        Truthiness is the connectivity signal: an empty tuple means
        unreachable, which is what `connectivity.connectivity_stats` reads by
        default.
        """
        if src not in self._states:
            raise KeyError(src)
        if targets is None:
            targets = [name for name in self._states if name != src]
        return tuple(
            name
            for name in targets
            if name != src and self.egress_interface(src, name) is not None
        )

    def sample_channel(self, a: str, b: str):
        """Evaluate the link joining `a` and `b` right now, on a dedicated
        probe RNG stream so recording it never perturbs simulated delivery."""
        link = self._link_for_pair.get(frozenset((a, b)))
        if link is None:
            raise NoLinkError(f"no link between {a!r} and {b!r}")
        t_s = self.env.now / 1000.0
        return link.channel.evaluate(
            self.position(a), self.position(b), t_s, self._probe_rng
        )

    def average_delivery(self, a: str, b: str) -> float:
        """The share of frames the link joining `a` and `b` delivers in the
        long run, with the two where they stand now: what lasts (distance,
        terrain, shadowing) kept, multipath and per-frame noise averaged away
        (`channel.Averaging`). The same both ways, and drawn from no random
        stream at all. Where `sample_channel` answers for one frame, this is
        what a label or a plan should be read from (wf-lb7e).

        Raises `NoLinkError` for a pair with no link, and `TypeError` for a
        link whose channel cannot average, rather than answer from one
        sample."""
        link = self._link_for_pair.get(frozenset((a, b)))
        if link is None:
            raise NoLinkError(f"no link between {a!r} and {b!r}")
        return averaging(link.channel).average_delivery(
            self.position(a), self.position(b)
        )

    def poll_local(self, node: str) -> bytes | None:
        """Pop the next payload delivered to `node`'s local host, if any —
        see `wf.PyDriver.poll_local`. Packets belonging to a `stream` are
        never returned here; their `Flow` consumed them."""
        state = self._states[node]
        self._drain_local(state, node)
        return state.inbox.popleft() if state.inbox else None

    # --- setup -----------------------------------------------------------

    def record(self, name: str, probe: Probe) -> None:
        """Register `probe` to be sampled once per recorder tick under
        column `name`."""
        self._probes[name] = probe

    def send(self, src: str, dest: str, payload: bytes, at_s: float) -> None:
        """Schedule `payload` for `queue_local_send` from `src` toward
        `dest` (a node name, or `"*"` to flood) at simulation time `at_s`."""
        self.env.process(self._send_proc(src, dest, payload, at_s))

    def host_send(self, node: str, frame: bytes) -> None:
        """Hand `node` a whole Ethernet frame from its host now, as a node's
        TAP interface does: the frame crosses the mesh to the node whose MAC
        it is addressed to (or to all of them, for a broadcast) and comes out
        of that node's `poll_local` unchanged.

        Unlike `send`, the router handles it at once rather than at the next
        tick. A node that is off drops it. `live.LiveRun` is the caller this
        exists for."""
        if len(frame) < 14:
            raise ValueError(f"{len(frame)} bytes is too short for an Ethernet frame")
        state = self._states[node]
        if not state.up:
            return
        state.driver.queue_local_send(wf.PyMac(frame[:6]), frame)
        self._tick_node(node)

    # --- drive -------------------------------------------------------------

    def run(self, until_s: float, *, sample_interval_ms: int = 50) -> Recorder:
        """Run the simulation from wherever it currently is up to `until_s`,
        sampling every registered probe every `sample_interval_ms`."""
        recorder = Recorder(interval_ms=sample_interval_ms)
        self._recorder = recorder
        self.env.process(self._sample_proc(sample_interval_ms, recorder))
        self.env.run(until=until_s * 1000)
        return recorder

    # --- internal SimPy processes ------------------------------------------

    def _tick_node(self, name: str) -> None:
        state = self._states[name]
        if not state.up:
            return
        # Tick timing keeps the whole milliseconds its results were measured on.
        # A wait before a re-flood is finer than that.
        paced = self._timing == "arrival"
        state.driver.tick(self.env.now if paced else int(self.env.now))
        if paced:
            self._wake_for_reflood(state, name)
        for iface, link in state.interfaces.items():
            frame = state.driver.poll_egress(iface)
            while frame is not None:
                if not self._withheld(name, frame):
                    frame = self._numbered(state, self._junked(name, frame))
                    hold_ms = self._held_ms(name, frame)
                    if hold_ms:
                        self.env.process(
                            self._held_proc(hold_ms, link, name, iface, frame)
                        )
                    else:
                        self._send_on(link, name, iface, frame)
                frame = state.driver.poll_egress(iface)
        self._drain_local(state, name)

    def _wake_for_reflood(self, state: _NodeState, name: str) -> None:
        """Tick `name` when its next waiting re-flood is due (design 61)."""
        after_ms = state.driver.next_reflood_ms()
        if after_ms is None:
            return
        at_ms = self.env.now + after_ms
        if state.wake_ms is None or at_ms < state.wake_ms:
            state.wake_ms = at_ms
            self.env.process(self._wake_proc(state, name, at_ms))

    def _wake_proc(self, state: _NodeState, name: str, at_ms: float):
        yield self.env.timeout(at_ms - self.env.now)
        # An earlier wake, or a reboot, may have replaced this one.
        if state.wake_ms == at_ms:
            state.wake_ms = None
            self._tick_node(name)

    def _withheld(self, name: str, frame: bytes) -> bool:
        entry = self._insiders.get(name)
        if entry is None or not entry[0].drops(frame, entry[1]):
            return False
        self._insider_drops[name] = self._insider_drops.get(name, 0) + 1
        # Its firmware knows what it dropped. Left counted, the frame would
        # have the captured node's own router refuse the innocent next hop, and
        # so give the route up.
        self._states[name].driver.void_sent(frame)
        return True

    def _junked(self, name: str, frame: bytes) -> bytes:
        """`frame` as `name`'s firmware puts it on the air: with the payload it
        swaps or strips, and a proof the next hop will accept."""
        entry = self._insiders.get(name)
        if entry is None or entry[0].junk is None:
            return frame
        state = self._states[name]
        signed = state.driver.auth_enabled
        trailer_len = forge.DIRECTED_TRAILER_LEN if signed else 0
        body = entry[0].junk_body(frame, trailer_len)
        if body is None:
            return frame
        trailer = b""
        if signed:
            key = self._hop_key(state, frame)
            # The router signed this frame for that neighbour just now.
            assert key is not None
            counter = int.from_bytes(frame[-trailer_len:][:8], "big")
            trailer = forge.directed_trailer(key, counter, state.mac, body)
        self._insider_junked[name] = self._insider_junked.get(name, 0) + 1
        return frame[: forge.LINK_HEADER_LEN] + body + trailer

    def _hop_key(self, state: _NodeState, frame: bytes) -> bytes | None:
        """The key a captured node shares with the neighbour `frame` is for, or
        `None` if it holds no certificate of that neighbour's."""
        peer = state.driver.neighbor_cert(wf.PyMac(frame[:6]))
        if peer is None or state.keypair is None:
            return None
        return forge.pairwise_key(state.keypair, peer.x_pubkey)

    def _numbered(self, state: _NodeState, frame: bytes) -> bytes:
        """`frame` from `state`'s router, numbered past what its firmware has
        replayed."""
        if state.keypair is None or not state.driver.auth_enabled:
            return frame
        counter = forge.hop_counter(frame)
        if counter is None:
            return frame
        # A node's links are emptied in turn, so counters do not leave in order.
        state.hop_counter = max(state.hop_counter, counter)
        if not state.replayed:
            return frame
        key = self._hop_key(state, frame)
        return forge.renumber(frame, counter + state.replayed, state.keypair, key)

    def _replay_proc(
        self, name: str, iface: int, link: Link, frame: bytes, at_s: float
    ):
        yield from self._wait_until(at_s)
        state = self._states[name]
        if not state.up:
            return
        frame = frame[:6] + bytes(state.mac.bytes) + frame[12:]
        if state.driver.auth_enabled and forge.hop_counter(frame) is not None:
            key = self._hop_key(state, frame)
            if key is None or state.keypair is None:
                return
            state.replayed += 1
            counter = state.hop_counter + state.replayed
            frame = forge.renumber(frame, counter, state.keypair, key)
        self._insider_replayed[name] = self._insider_replayed.get(name, 0) + 1
        self._schedule_delivery(link, name, iface, frame)

    def _held_ms(self, name: str, frame: bytes) -> float:
        entry = self._insiders.get(name)
        hold_ms = 0.0 if entry is None else entry[0].holds_ms(frame)
        if hold_ms:
            self._insider_delays[name] = self._insider_delays.get(name, 0) + 1
        return hold_ms

    def _held_proc(
        self, hold_ms: float, link: Link, name: str, iface: int, frame: bytes
    ):
        state = self._states[name]
        boot = state.boot
        yield self.env.timeout(hold_ms)
        if state.up and state.boot == boot:
            self._send_on(link, name, iface, frame)

    def _send_on(self, link: Link, name: str, iface: int, frame: bytes) -> None:
        """Put a frame `name`'s router emitted on the air, and count it."""
        state = self._states[name]
        state.tx_frames += 1
        state.tx_bytes += len(frame)
        flow, seq = self._stream_packet(frame)
        if flow is not None:
            to = self._mac_names.get(bytes(frame[:6]))
            flow.record_hop(seq, Hop(self.env.now / 1000.0, name, to))
        self._schedule_delivery(link, name, iface, frame)

    def _stream_packet(self, frame: bytes) -> tuple[Flow | None, int]:
        """The flow and seq of the stream packet `frame` carries, or
        `(None, 0)` if it carries none."""
        if not self._flows:
            return None, 0
        found = find_payload(frame)
        if found is None or found[0] >= len(self._flows):
            return None, 0
        flow = self._flows[found[0]]
        if not 0 <= found[1] < len(flow.sent):
            return None, 0
        return flow, found[1]

    def _misbehave_proc(self, node: str, insider: Insider, at_s: float):
        yield from self._wait_until(at_s)
        # A copy, so two radios given one `ReportDropper` keep separate counts.
        insider = dataclasses.replace(insider)
        # Its own stream, so a grayhole never shifts the channel's draws.
        self._insiders[node] = (insider, Random(f"{self._seed}:insider:{node}"))

    def _drain_local(self, state: _NodeState, name: str) -> None:
        """Move what the router delivered locally into `state.inbox`,
        handing stream packets to their flow on the way."""
        t_s = self.env.now / 1000.0
        payload = state.driver.poll_local()
        while payload is not None:
            decoded = decode_payload(payload)
            if (
                decoded is not None
                and decoded[0] < len(self._flows)
                and self._flows[decoded[0]].dest == name
            ):
                self._flows[decoded[0]].record_received(decoded[1], t_s)
            elif not any(hook(payload) for hook in self._local_hooks.get(name, ())):
                state.inbox.append(payload)
            payload = state.driver.poll_local()

    def _tick_proc(self, name: str):
        self._tick_node(name)
        state = self._states[name]
        # Every node runs its own clock: after booting, its tick grid starts
        # at a phase of its own (seeded by name, so runs stay reproducible).
        # A shared grid would key every node's timers to the same instants,
        # and on a half-duplex medium nodes in lockstep never hear each other.
        phase_ms = Random(f"{self._seed}:{name}").uniform(0.0, state.tick_interval_ms)
        yield self.env.timeout(phase_ms)
        self._tick_node(name)
        while True:
            yield self.env.timeout(state.tick_interval_ms)
            self._tick_node(name)

    def _schedule_delivery(
        self, link: Link, src_name: str, src_iface: int, frame: bytes
    ) -> None:
        if link.name in self._down_links or not self._states[src_name].up:
            return
        if link.medium is not None:
            self._enqueue(link, src_name, src_iface, frame)
            return
        if self._timing == "arrival":
            # No medium, so no airtime and no queue to wait in: only the
            # transmit delay, each frame after the one staged before it.
            state = self._states[src_name]
            key = (src_name, link.name or "")
            boot, free_ms = self._wire_free.get(key, (state.boot, self.env.now))
            if boot != state.boot:
                free_ms = self.env.now
            depart_ms = max(self.env.now, free_ms) + self._tx_delay_ms(src_name, link)
            self._wire_free[key] = (state.boot, depart_ms)
            if depart_ms > self.env.now:
                self.env.process(
                    self._wire_proc(depart_ms - self.env.now, link, src_name, frame)
                )
                return
        self._air_wire(link, src_name, frame)

    def _air_wire(self, link: Link, src_name: str, frame: bytes) -> None:
        """Put `frame` on the air of a link with no medium, now."""
        tx_pos = self._states[src_name].node.mobility.position(self.env.now / 1000.0)
        receivers = self._receivers_for(link, src_name)
        self._air(link, frame, tx_pos, receivers, self._delivery_rng)

    def _wire_proc(self, wait_ms: float, link: Link, src_name: str, frame: bytes):
        state = self._states[src_name]
        boot = state.boot
        yield self.env.timeout(wait_ms)
        # Lost if the sender went down, or the link was cut, while it waited.
        if state.up and state.boot == boot and link.name not in self._down_links:
            self._air_wire(link, src_name, frame)

    def _tx_delay_ms(self, src: str, link: Link) -> float:
        """Under arrival timing, how long `src`'s radio on `link` waits
        before its next transmission: `U(0, max)`, where `max` is the link's
        `tx_delay_s`, or a captured node's own `Insider.tx_delay_ms`. Drawn
        from the delivery stream, and only when `max` is positive, so a run
        with no delay draws exactly what tick timing does. Zero under tick
        timing."""
        if self._timing != "arrival":
            return 0.0
        entry = self._insiders.get(src)
        max_ms = entry[0].tx_delay_ms if entry is not None else link.tx_delay_s * 1000.0
        if max_ms <= 0.0:
            return 0.0
        return self._delivery_rng.uniform(0.0, max_ms)

    def _air(
        self,
        link: Link,
        frame: bytes,
        tx_pos: Vec3,
        receivers: Sequence[str],
        rng: Random,
        sender: Adversary | None = None,
    ) -> None:
        """Send `frame` from `tx_pos` over an uncontended `link`. `sender` is
        set when an adversary transmits, so it does not overhear itself."""
        t_s = self.env.now / 1000.0
        # Tap on transmit, not on delivery: a listener hears what went out
        # over the medium, including the frames a lossy channel then drops
        # before they reach their intended receiver.
        # `Link.__post_init__` always fills `name`; the `or ""` is only to
        # keep the key a `str` for the type checker.
        self._react(link, tx_pos, t_s, sender, link.band_at(t_s))
        for tap in self._taps.get(link.name or "", ()):
            tap.capture(t_s, frame)
        for listener in self._listeners.get(link.name or "", ()):
            if sender is None or listener.tap.at != sender:
                self._overhear(listener, link, tx_pos, frame, t_s, sender)
        channel = self._gained(link, sender.tx_gain_db if sender else 0.0)
        for dst_name in receivers:
            dst_state = self._states[dst_name]
            if not dst_state.up:
                continue
            rx_pos = dst_state.node.mobility.position(t_s)
            sample = channel.evaluate(tx_pos, rx_pos, t_s, rng)
            rssi = sample.metrics.rssi_dbm
            if self._jammers and rssi is not None:
                jam_mw = self._jamming_mw(link, rx_pos, t_s, t_s)
                if (
                    jam_mw > 0.0
                    and rssi - 10.0 * math.log10(jam_mw) < DEFAULT_CAPTURE_DB
                ):
                    self._stats(dst_name, link.name or "").jammed += 1
                    continue
            if rng.random() < sample.delivery_probability:
                dst_iface = self._link_iface[id(link)][dst_name]
                self.env.process(
                    self._deliver(
                        sample.latency_ms,
                        dst_state,
                        dst_state.boot,
                        dst_iface,
                        frame,
                        sample.metrics,
                    )
                )

    def _overhear(
        self,
        listener: _Listener,
        link: Link,
        tx_pos: Vec3,
        frame: bytes,
        t_s: float,
        sender: Adversary | None,
    ) -> None:
        """Whether a positioned wiretap receives this frame on an uncontended
        link: the same jamming test and delivery draw a member gets."""
        gain_db = listener.antenna_gain_db
        channel = self._gained(link, gain_db + (sender.tx_gain_db if sender else 0.0))
        sample = listener.sample(channel, tx_pos, t_s)
        rssi = sample.metrics.rssi_dbm
        if self._jammers and rssi is not None:
            jam_mw = self._jamming_mw(link, listener.mobility.position(t_s), t_s, t_s)
            jam_mw *= 10.0 ** (gain_db / 10.0)  # through the same antenna
            if jam_mw > 0.0 and rssi - 10.0 * math.log10(jam_mw) < DEFAULT_CAPTURE_DB:
                listener.tap.missed += 1
                return
        if listener.rng.random() < sample.delivery_probability:
            self._heard(listener, t_s, frame, sample.latency_ms)
        else:
            listener.tap.missed += 1

    def _heard(
        self,
        listener: _Listener,
        t_s: float,
        frame: bytes,
        latency_ms: float,
    ) -> None:
        """Record a frame a positioned listener received, and hand it to its
        policy once `latency_ms` has passed."""
        captured = listener.tap.capture(t_s, frame)
        if captured is not None and listener.on_hear is not None:
            # A process even with no latency, so the policy never runs in the
            # middle of the transmission it is reacting to.
            self.env.process(self._on_hear_proc(listener.on_hear, captured, latency_ms))

    def _on_hear_proc(
        self,
        on_hear: Callable[[CapturedFrame], None],
        frame: CapturedFrame,
        latency_ms: float,
    ):
        yield self.env.timeout(latency_ms)
        on_hear(frame)

    def _every_proc(self, period_s: float, action: Callable[[], None], start_s: float):
        yield from self._wait_until(start_s)
        while True:
            action()
            yield self.env.timeout(period_s * 1000.0)

    def _overhear_proc(
        self,
        listener: _Listener,
        link: Link,
        cut_off: Callable[[], bool],
        sample: ChannelSample,
        frame: bytes,
        airtime_ms: float,
    ):
        """The contended-link form of `_overhear`, judged when the frame ends:
        everything overlapping it at the listener interferes, and a listener
        that transmitted on this link meanwhile heard nothing."""
        assert link.medium is not None
        start_ms = self.env.now
        end_ms = start_ms + airtime_ms
        rssi = sample.metrics.rssi_dbm
        heard_dbm = 0.0 if rssi is None else float(rssi)
        mine = (start_ms, end_ms, heard_dbm)
        if rssi is not None or sample.delivery_probability > 0.0:
            listener.on_air = [
                each for each in listener.on_air if each[1] > start_ms - _HISTORY_MS
            ]
            listener.on_air.append(mine)
        yield self.env.timeout(airtime_ms)
        if cut_off():
            listener.tap.missed += 1  # the transmitter powered off mid-frame
            return
        assert listener.tap.at is not None
        own = self._adversary_radios.get((listener.tap.at.name, link.name or ""))
        if own is not None and own.transmitted_during(start_ms, end_ms):
            listener.tap.missed += 1
            return
        interference_mw = sum(
            10.0 ** (other[2] / 10.0)
            for other in listener.on_air
            if other is not mine and other[0] < end_ms and other[1] > start_ms
        )
        if self._jammers and rssi is not None:
            jam_mw = self._jamming_mw(
                link,
                listener.mobility.position(start_ms / 1000.0),
                start_ms / 1000.0,
                end_ms / 1000.0,
            )
            # The same antenna; `on_air` levels already carry its gain.
            interference_mw += jam_mw * 10.0 ** (listener.antenna_gain_db / 10.0)
        drowned = (
            interference_mw > 0.0
            and heard_dbm - 10.0 * math.log10(interference_mw) < link.medium.capture_db
        )
        if not drowned and listener.rng.random() < sample.delivery_probability:
            self._heard(listener, start_ms / 1000.0, frame, sample.latency_ms)
        else:
            listener.tap.missed += 1

    def _deliver(
        self,
        latency_ms: float,
        dst_state: _NodeState,
        boot: int,
        dst_iface: int,
        frame: bytes,
        metrics: wf.PyLinkMetrics,
    ):
        if latency_ms > 0:
            yield self.env.timeout(latency_ms)
        # Lost if the receiver went down (or down and back up) mid-flight.
        if not dst_state.up or dst_state.boot != boot:
            return
        self._push_rx(dst_state, dst_iface, frame, metrics)

    def _push_rx(
        self,
        dst_state: _NodeState,
        dst_iface: int,
        frame: bytes,
        metrics: wf.PyLinkMetrics,
    ) -> None:
        """Hand a frame that survived the air to `dst_state`'s router —
        unless that node is compromised and the frame carries its own
        revocation, which its firmware discards."""
        name = dst_state.node.name
        flow, seq = self._stream_packet(frame)
        if flow is not None and bytes(frame[:6]) == bytes(dst_state.mac.bytes):
            flow.record_heard(seq, name)
        if name in self._compromised and any(
            record in frame for record in self._revocation_bytes.get(name, ())
        ):
            self._compromise_discards[name] = self._compromise_discards.get(name, 0) + 1
            return
        for hook in self._frame_hooks.get(name, ()):
            if hook(dst_state.interfaces[dst_iface].name or "", frame):
                return
        tunnel = self._wormholes.get(name)
        if tunnel is not None and tunnel.is_open(self.env.now / 1000.0):
            if tunnel.passes is not None and not tunnel.passes(frame):
                tunnel.withheld += 1
            else:
                tunnel.tunnelled += 1
                self.env.process(
                    self._inject_proc(
                        tunnel.far_end(name),
                        frame,
                        (self.env.now + tunnel.latency_ms) / 1000.0,
                        None,
                    )
                )
            return
        dst_state.driver.push_rx(dst_iface, frame, metrics)
        if self._timing == "arrival":
            # Process it now, as a shell's `handle_link_result` does, rather
            # than at the next tick (design 50 §3.1).
            self._tick_node(name)

    # --- contended medium ---------------------------------------------------

    def _receivers_for(self, link: Link, src: str) -> tuple[str, ...]:
        """The members of `link` worth evaluating a frame from `src` at.

        Everyone but `src`, except that where `src` and a receiver are both
        `Static` and the channel has a hard range cutoff (`max_range_m`, on it
        or on the model it wraps), a receiver beyond that range is dropped once
        and for all. On a large segment that is most of it, and asking the
        channel per frame for an answer fixed at construction is the dominant
        cost of a big simulation.
        """
        key = (id(link), src)
        cached = self._receivers.get(key)
        if cached is not None:
            return cached
        others = [n for n in link.endpoints if n != src]
        channel: object = link.channel
        max_range = None
        while channel is not None and max_range is None:
            max_range = getattr(channel, "max_range_m", None)
            channel = getattr(channel, "base", None)
        src_mob = self._states[src].node.mobility
        if max_range is not None and isinstance(src_mob, Static):
            src_pos = src_mob.position(0.0)
            others = [
                n
                for n in others
                if not isinstance(self._states[n].node.mobility, Static)
                or src_pos.distance_to(self._states[n].node.mobility.position(0.0))
                <= max_range
            ]
        result = tuple(others)
        self._receivers[key] = result
        return result

    def _radio(self, node: str, link: Link) -> _Radio:
        key = (node, link.name or "")
        radio = self._radios.get(key)
        if radio is None:
            radio = self._radios[key] = _Radio()
        return radio

    def _enqueue(self, link: Link, src: str, iface: int, frame: bytes) -> None:
        """Put `frame` on `src`'s radio for `link`: straight onto the air if
        the radio is idle and owes no off-time, into its queue otherwise."""
        assert link.medium is not None
        radio = self._radio(src, link)
        entry = (self._states[src].boot, iface, frame)
        if not radio.sending:
            radio.sending = True
            first = None
            if radio.off_until_ms <= self.env.now:
                first = entry
            else:
                radio.queue.append(entry)
            self.env.process(self._radio_proc(link, src, radio, first))
            return
        if len(radio.queue) >= link.medium.queue_limit:
            self._stats(src, link.name or "").queue_drops += 1
            return
        radio.queue.append(entry)

    def _radio_proc(
        self,
        link: Link,
        src: str,
        radio: _Radio,
        first: tuple[int, int, bytes] | None,
    ):
        assert link.medium is not None
        medium = link.medium
        stats = self._stats(src, link.name or "")
        state = self._states[src]
        csma = medium.csma
        pending = first
        # With `csma`, the frame being resent and how many times it has gone.
        exchange: _Exchange | None = None
        attempts = 0
        while True:
            if pending is None:
                if not radio.queue:
                    break
                wait_ms = radio.off_until_ms - self.env.now
                if wait_ms > 0:
                    stats.duty_wait_s += wait_ms / 1000.0
                    yield self.env.timeout(wait_ms)
                if not radio.queue:
                    break
                pending = radio.queue.popleft()
            boot, iface, frame = pending
            pending = None
            # At the head of the queue, the radio's transmit delay: it stays
            # busy meanwhile, so nothing overtakes the frame (design 50 §3.2).
            delay_ms = self._tx_delay_ms(src, link) if attempts == 0 else 0.0
            if delay_ms > 0.0:
                yield self.env.timeout(delay_ms)
            yield from self._settle(link, src)
            if csma is not None:
                yield from self._await_channel(link, csma, src, radio, boot, attempts)
            if not state.up or link.name in self._down_links:
                # Powered off or cut with frames still queued: they die with it.
                stats.outage_losses += 1 + len(radio.queue)
                radio.queue.clear()
                break
            if boot != state.boot:
                # Queued by the router this node had before it rebooted.
                stats.outage_losses += 1
                exchange, attempts = None, 0
                continue
            airtime_ms = medium.phy.airtime_s(len(frame)) * 1000.0
            if csma is not None and exchange is None:
                exchange = _Exchange(src, self.env.event())
            self._transmit(link, src, frame, airtime_ms, exchange)
            stats.tx_frames += 1
            stats.tx_airtime_s += airtime_ms / 1000.0
            yield self.env.timeout(airtime_ms)
            radio.off_until_ms = (
                self.env.now + medium.off_time_s(airtime_ms / 1000.0) * 1000.0
            )
            if csma is None or exchange is None:
                continue
            stats.retries += attempts > 0
            attempts += 1
            if _wants_ack(frame):
                yield exchange.acked | self.env.timeout(csma.ack_timeout_s * 1000.0)
                if not exchange.acked.triggered:
                    if attempts < csma.attempts:
                        pending = (boot, iface, frame)
                        continue
                    stats.gave_up += 1
            exchange, attempts = None, 0
        radio.sending = False

    def _settle(self, link: Link, src: str):
        """Wait while `src`'s radio settles on a new channel (`tune`), holding
        its frame. Asked again after the wait, since it may have been retuned
        meanwhile."""
        while (
            tuning := self._tunings.get((src, link.name or ""))
        ) is not None and tuning.ready_ms > self.env.now:
            yield self.env.timeout(tuning.ready_ms - self.env.now)

    def _await_channel(
        self,
        link: Link,
        csma: Csma,
        src: str,
        radio: _Radio,
        boot: int,
        failed: int,
    ):
        """Listen before talk (design 56 §3.2): return once `src`'s radio may
        send a frame that has failed `failed` times, or at once if the node or
        the link goes down first.

        The countdown is judged when it would end rather than slot by slot:
        whatever the radio sensed meanwhile (`_Radio.busy`) is looked up then,
        the slots counted before it are kept, and the rest resume one DIFS
        after it. A signal that starts less than half a slot before the end is
        too late to notice, which is how two radios that draw the same slot
        still collide."""
        state = self._states[src]
        difs_ms, slot_ms = csma.difs_s * 1000.0, csma.slot_s * 1000.0
        window = min(csma.cw_max, (csma.cw_min + 1) * 2**failed - 1)
        left = self._delivery_rng.randint(0, window)
        quiet_ms = self.env.now  # since when the channel has been quiet
        while state.up and state.boot == boot and link.name not in self._down_links:
            radio.busy = [b for b in radio.busy if b[1] > quiet_ms]
            # Past everything on the air at `quiet_ms`.
            while ends := [e for s, e in radio.busy if s <= quiet_ms < e]:
                quiet_ms = max(ends)
            send_ms = quiet_ms + difs_ms + left * slot_ms
            if send_ms > self.env.now:
                yield self.env.timeout(send_ms - self.env.now)
            cut_ms = min(
                (
                    s
                    for s, e in radio.busy
                    if e > quiet_ms and s < send_ms - slot_ms / 2
                ),
                default=None,
            )
            if cut_ms is not None:
                left -= _slots_counted(cut_ms - quiet_ms - difs_ms, slot_ms, left)
                quiet_ms = cut_ms
                continue
            noisy_ms = self._noisy_ms(link, csma, src, quiet_ms, send_ms)
            if noisy_ms > 0.0:
                idle_ms = send_ms - quiet_ms - noisy_ms
                left -= _slots_counted(idle_ms - difs_ms, slot_ms, left)
                yield self.env.timeout(_NOISE_POLL_MS)
                quiet_ms = self.env.now
                continue
            settled_ms = self.env.now
            yield from self._settle(link, src)
            if self.env.now == settled_ms:
                return
            quiet_ms = self.env.now  # retuned: listen afresh on the new channel

    def _noisy_ms(
        self, link: Link, csma: Csma, src: str, start_ms: float, end_ms: float
    ) -> float:
        """How much of the window jammers `src` hears above `csma.energy_dbm`
        were on for: the longest-lasting one's share, since they overlap."""
        if not self._jammers or end_ms <= start_ms:
            return 0.0
        start_s, end_s = start_ms / 1000.0, end_ms / 1000.0
        noise_mw = self._jamming_mw(
            link,
            self._states[src].node.mobility.position(end_s),
            start_s,
            end_s,
            self._tunings.get((src, link.name or "")),
        )
        if noise_mw < 10.0 ** (csma.energy_dbm / 10.0):
            return 0.0
        return 1000.0 * max(
            j.on_time_s(start_s, end_s)
            for j in self._jammers
            if j.reaches(link.name or "")
        )

    def _acknowledge(
        self, link: Link, csma: Csma, dst: str, radio: _Radio, rec: _Reception
    ):
        """`dst`'s radio answers `rec`, a unicast frame it has just decoded,
        with an ACK one SIFS later. Wiretaps do not record ACKs, which carry
        no mesh traffic."""
        yield self.env.timeout(csma.sifs_s * 1000.0)
        state = self._states[dst]
        if not state.up or state.boot != rec.boot or link.name in self._down_links:
            return
        if self._tunings.get((dst, link.name or "")) is not rec.tuning:
            return
        ack_ms = csma.ack_s * 1000.0
        self._stats(dst, link.name or "").tx_airtime_s += csma.ack_s
        self._transmit(link, dst, b"", ack_ms, rec.exchange, is_ack=True)

    def _transmit(
        self,
        link: Link,
        src: str,
        frame: bytes,
        airtime_ms: float,
        exchange: _Exchange | None = None,
        *,
        is_ack: bool = False,
    ) -> None:
        """Start `frame` on the air from `src`: record the transmission (for
        half-duplex), let wiretaps hear it, and open a reception at every
        receiver the signal reaches. `exchange` and `is_ack` are as for
        `_Reception`."""
        now = self.env.now
        tx_radio = self._radio(src, link)
        _prune(tx_radio, now, tx_radio.longest_ms)
        tx_radio.tx_intervals.append((now, now + airtime_ms))
        tx_radio.longest_ms = max(tx_radio.longest_ms, airtime_ms)
        state = self._states[src]
        boot = state.boot
        self._air_contended(
            link,
            frame,
            state.node.mobility.position(now / 1000.0),
            self._receivers_for(link, src),
            self._delivery_rng,
            airtime_ms,
            lambda: state.boot != boot,
            band=self._band_on(src, link, now / 1000.0),
            exchange=exchange,
            is_ack=is_ack,
        )

    def _air_contended(
        self,
        link: Link,
        frame: bytes,
        tx_pos: Vec3,
        receivers: Sequence[str],
        rng: Random,
        airtime_ms: float,
        cut_off: Callable[[], bool],
        sender: Adversary | None = None,
        *,
        band: Band | None,
        exchange: _Exchange | None = None,
        is_ack: bool = False,
    ) -> None:
        """Put `frame` on the air of a contended `link` from `tx_pos`, on
        `band`; `exchange` and `is_ack` are as for `_Reception`, and the other
        arguments as for `_air`.

        A receiver the signal takes time to reach (`ChannelSample.latency_ms`)
        hears it that much later, and collisions and half-duplex are judged
        then. Its radio must be on, and on `band`, both now and then: one that
        boots or tunes in while the signal travels misses it, because drawing
        a sample for a radio that is off would shift every later random draw.
        Wiretaps, adversaries and reactive jammers do not wait: they take a
        frame as heard when it is sent. Nor does an ACK timeout allow for the
        travel, so `Medium.csma` suits radio distances only."""
        assert link.medium is not None
        t_s = self.env.now / 1000.0
        self._react(link, tx_pos, t_s, sender, band)
        for tap in () if is_ack else self._taps.get(link.name or "", ()):
            tap.capture(t_s, frame)
        for listener in () if is_ack else self._listeners.get(link.name or "", ()):
            if sender is not None and listener.tap.at == sender:
                continue
            gain_db = listener.antenna_gain_db
            if sender is not None:
                gain_db += sender.tx_gain_db
            sample = listener.sample(self._gained(link, gain_db), tx_pos, t_s)
            self.env.process(
                self._overhear_proc(listener, link, cut_off, sample, frame, airtime_ms)
            )
        channel = self._gained(link, sender.tx_gain_db if sender else 0.0)
        for dst in receivers:
            dst_state = self._states[dst]
            if not dst_state.up:
                continue
            tuning = self._tunings.get((dst, link.name or ""))
            if self._tunings and self._band_on(dst, link, t_s) != band:
                continue  # listening on another channel
            sample = channel.evaluate(
                tx_pos, dst_state.node.mobility.position(t_s), t_s, rng
            )
            rssi = sample.metrics.rssi_dbm
            if sample.delivery_probability == 0.0 and rssi is None:
                continue  # beyond any reach: no signal, no interference
            arrives_ms = self.env.now + sample.latency_ms
            reception = _Reception(
                cut_off=cut_off,
                rng=rng,
                start_ms=arrives_ms,
                end_ms=arrives_ms + airtime_ms,
                rssi_dbm=0.0 if rssi is None else float(rssi),
                has_rssi=rssi is not None,
                frame=frame,
                metrics=sample.metrics,
                delivery_probability=sample.delivery_probability,
                iface=self._link_iface[id(link)][dst],
                boot=dst_state.boot,
                tuning=tuning,
                exchange=exchange,
                is_ack=is_ack,
            )
            if sample.latency_ms > 0.0:
                self.env.process(self._sent_proc(reception, airtime_ms))
                self.env.process(self._travel_proc(link, dst, reception))
            else:
                self._receive(link, dst, reception)

    def _travel_proc(self, link: Link, dst: str, rec: _Reception):
        """Carry `rec`'s signal to `dst`, whose radio starts hearing it only at
        `rec.start_ms`."""
        yield self.env.timeout(rec.start_ms - self.env.now)
        self._receive_if_up(link, dst, rec)

    def _sent_proc(self, rec: _Reception, airtime_ms: float):
        """Settle whether the transmitter lasted `rec`'s frame as it finishes
        sending: what is already on its way arrives, whatever becomes of the
        sender after."""
        yield self.env.timeout(airtime_ms)
        lost = rec.cut_off()
        rec.cut_off = lambda: lost

    def _receive_if_up(self, link: Link, dst: str, rec: _Reception) -> None:
        """`_receive`, for a signal that has travelled, as `_air_contended`
        asks it of one that has not: a node that is off now hears nothing, and
        one tuned elsewhere since does not either. One that was off or
        elsewhere when it was sent never gets this far."""
        state = self._states[dst]
        if not state.up:
            return
        rec.boot = state.boot
        tuning = self._tunings.get((dst, link.name or ""))
        if tuning is not rec.tuning:
            return
        self._receive(link, dst, rec)

    def _receive(self, link: Link, dst: str, rec: _Reception) -> None:
        """`rec`'s signal reaches `dst` now: its radio is busy with it from
        here to the end of the frame, when `_reception_proc` judges it."""
        assert link.medium is not None
        csma = link.medium.csma
        now, end = self.env.now, rec.end_ms
        radio = self._radio(dst, link)
        _prune(radio, now, radio.longest_ms)
        radio.receptions.append(rec)
        if csma is not None and rec.rssi_dbm >= csma.sense_dbm:
            radio.sensed(now, end)
        radio.longest_ms = max(radio.longest_ms, end - rec.start_ms)
        busy_from = max(now, radio.rx_busy_until_ms)
        if end > busy_from:
            self._stats(dst, link.name or "").rx_airtime_s += (end - busy_from) / 1000.0
            radio.rx_busy_until_ms = end
        self.env.process(self._reception_proc(link, dst, radio, rec))

    def _reception_proc(self, link: Link, dst: str, radio: _Radio, rec: _Reception):
        assert link.medium is not None
        yield self.env.timeout(rec.end_ms - self.env.now)
        dst_state = self._states[dst]
        stats = self._stats(dst, link.name or "")
        loss = self._reception_loss(link, dst, radio, rec)
        if rec.is_ack:
            # Not a frame: what happens to one shows up as a retry, or none.
            exchange = rec.exchange
            if (
                exchange is not None
                and loss is None
                and dst == exchange.src
                and not exchange.acked.triggered
            ):
                exchange.acked.succeed()
            return
        csma = link.medium.csma
        if loss is not None:
            setattr(stats, loss, getattr(stats, loss) + 1)
            if (
                csma is not None
                and loss in ("collisions", "jammed", "noise_losses")
                and rec.rssi_dbm >= csma.sense_dbm
            ):
                # It cannot tell whose the frame was, so it leaves room for an
                # ACK in case somebody else owes one (802.11's EIFS).
                now = self.env.now
                radio.sensed(now, now + (csma.sifs_s + csma.ack_s) * 1000.0)
            return
        if csma is not None and _wants_ack(rec.frame):
            # Whoever decodes a unicast frame leaves room for its ACK, the
            # node that sends that ACK included.
            now = self.env.now
            radio.sensed(now, now + (csma.sifs_s + csma.ack_s) * 1000.0)
            if rec.frame[:6] == bytes(dst_state.mac.bytes):
                self.env.process(self._acknowledge(link, csma, dst, radio, rec))
            if rec.exchange is not None:
                if dst in rec.exchange.handed_up:
                    stats.duplicates += 1
                    return
                rec.exchange.handed_up.add(dst)
        # Counted only once the router actually has it.
        stats.rx_frames += 1
        self._push_rx(dst_state, rec.iface, rec.frame, rec.metrics)

    def _reception_loss(
        self, link: Link, dst: str, radio: _Radio, rec: _Reception
    ) -> str | None:
        """Judge `rec` as it ends: `None` if `dst`'s radio decoded it, else the
        `RadioStats` field that counts what it was lost to."""
        assert link.medium is not None
        dst_state = self._states[dst]
        if not dst_state.up or dst_state.boot != rec.boot:
            return "outage_losses"  # the receiver powered off mid-frame
        if rec.cut_off():
            return "outage_losses"  # the transmitter powered off mid-frame
        if self._tunings.get((dst, link.name or "")) is not rec.tuning or (
            rec.tuning is not None and rec.start_ms < rec.tuning.ready_ms
        ):
            return "retune_losses"  # it changed channel under the frame
        if radio.transmitted_during(rec.start_ms, rec.end_ms):
            return "half_duplex_losses"
        overlap_mw = sum(
            10.0 ** (other.rssi_dbm / 10.0)
            for other in radio.receptions
            if other is not rec
            and other.start_ms < rec.end_ms
            and other.end_ms > rec.start_ms
        )
        jam_mw = 0.0
        phy = link.medium.phy
        if self._jammers and rec.has_rssi and isinstance(phy, LoRaPhy):
            lost = self._lora_symbols_lost(
                link, phy, rec, dst_state.node.mobility, overlap_mw
            )
            if lost is not None:
                return "jammed" if lost else "collisions"
            overlap_mw = 0.0  # judged symbol by symbol, and survived
        elif self._jammers and rec.has_rssi:
            jam_mw = self._jamming_mw(
                link,
                dst_state.node.mobility.position(rec.start_ms / 1000.0),
                rec.start_ms / 1000.0,
                rec.end_ms / 1000.0,
                rec.tuning,
            )
        interference_mw = overlap_mw + jam_mw
        if interference_mw > 0.0:
            sir_db = rec.rssi_dbm - 10.0 * math.log10(interference_mw)
            if sir_db < link.medium.capture_db:
                # Blame whichever contributed more of the interference.
                return "jammed" if jam_mw >= overlap_mw else "collisions"
        if rec.rng.random() >= rec.delivery_probability:
            return "noise_losses"
        return None

    def _lora_symbols_lost(
        self,
        link: Link,
        phy: LoRaPhy,
        rec: _Reception,
        rx_mobility: Mobility,
        overlap_mw: float,
    ) -> bool | None:
        """Judge `rec` on a LoRa link symbol by symbol (`LoRaPhy.survives`):
        `None` if it decodes, else whether the jammers (`True`) or the
        overlapping frames (`False`) did more of the damage.

        Each symbol meets the overlapping frames' power whole (as the generic
        rule does: they are judged per frame) plus each jammer's in-band
        power times the share of the symbol it was on for. A demodulator
        integrates the dechirped symbol over its duration, so a noise-like
        burst over a fraction of it adds only that fraction of its energy.
        A symbol is lost when its signal falls short of the capture margin
        over that sum."""
        assert link.medium is not None
        start_s = rec.start_ms / 1000.0
        end_s = rec.end_ms / 1000.0
        rx = rx_mobility.position(start_s)
        band = link.band_at(start_s) if rec.tuning is None else rec.tuning.band
        jammers = [
            (j, 10.0 ** (j.received_dbm(rx, start_s) / 10.0) * share)
            for j in self._jammers
            if j.reaches(link.name or "")
            and j.overlaps(start_s, end_s)
            and (share := j.in_band_fraction(band)) > 0.0
        ]
        signal_mw = 10.0 ** (rec.rssi_dbm / 10.0)
        floor_mw = signal_mw / 10.0 ** (link.medium.capture_db / 10.0)
        if not jammers:  # every symbol meets the same power: the frame rule
            return None if overlap_mw <= floor_mw else False
        worst_jam_mw = 0.0

        def symbol_lost(off_start_s: float, off_end_s: float) -> bool:
            nonlocal worst_jam_mw
            a_s, b_s = start_s + off_start_s, start_s + off_end_s
            jam_mw = sum(mw * j.on_time_s(a_s, b_s) / (b_s - a_s) for j, mw in jammers)
            if overlap_mw + jam_mw > floor_mw:
                worst_jam_mw = max(worst_jam_mw, jam_mw)
                return True
            return False

        if phy.survives(len(rec.frame), symbol_lost):
            return None
        return worst_jam_mw >= overlap_mw

    def _inject_proc(
        self, src: str | Adversary, frame: bytes, at_s: float, link: str | None
    ):
        target_ms = at_s * 1000
        if target_ms > self.env.now:
            yield self.env.timeout(target_ms - self.env.now)
        self._inject_now(src, frame, link)

    def _inject_now(self, src: str | Adversary, frame: bytes, link: str | None) -> None:
        """Transmit `frame` on each of `src`'s links (or just `link`) right
        now, through the ordinary delivery path — so injected traffic is
        subject to the same channel model, and visible to the same wiretaps,
        as anything a router emitted."""
        if isinstance(src, Adversary):
            assert link is not None
            self._adversary_send(src, self._link_named(link), frame)
            return
        for iface, candidate in self._states[src].interfaces.items():
            if link is None or candidate.name == link:
                self._schedule_delivery(candidate, src, iface, frame)

    def _adversary_send(self, adversary: Adversary, link: Link, frame: bytes) -> None:
        """Transmit `frame` from `adversary`'s position into `link`, or queue
        it behind the one that radio is already sending."""
        if link.name in self._down_links:
            return
        key = (adversary.name, link.name or "")
        rng = self._adversary_rngs.get(key)
        if rng is None:
            seed = f"{self._seed}:transmit:{adversary.name}:{link.name}"
            rng = self._adversary_rngs[key] = Random(seed)
        stats = self._adversary_stats[adversary.name]
        if link.medium is None:
            stats.tx_frames += 1
            tx_pos = adversary.mobility.position(self.env.now / 1000.0)
            self._air(link, frame, tx_pos, link.endpoints, rng, adversary)
            return
        radio = self._adversary_radios.setdefault(key, _Radio())
        if radio.sending and len(radio.queue) >= link.medium.queue_limit:
            stats.queue_drops += 1
            return
        radio.queue.append((0, 0, frame))  # no router: no boot or interface
        if not radio.sending:
            radio.sending = True
            self.env.process(self._adversary_radio_proc(adversary, link, radio, rng))

    def _adversary_radio_proc(
        self, adversary: Adversary, link: Link, radio: _Radio, rng: Random
    ):
        assert link.medium is not None
        stats = self._adversary_stats[adversary.name]
        while radio.queue:
            # The frame stays queued while the off-time is waited out.
            wait_ms = radio.off_until_ms - self.env.now
            if wait_ms > 0:
                stats.duty_wait_s += wait_ms / 1000.0
                yield self.env.timeout(wait_ms)
            if link.name in self._down_links:
                stats.outage_losses += len(radio.queue)
                radio.queue.clear()
                break
            _, _, frame = radio.queue.popleft()
            airtime_ms = link.medium.phy.airtime_s(len(frame)) * 1000.0
            spent_s = self._adversary_spent_s(adversary)
            if not adversary.can_afford(spent_s + airtime_ms / 1000.0):
                stats.budget_drops += 1
                continue
            now = self.env.now
            _prune(radio, now, _HISTORY_MS)
            radio.tx_intervals.append((now, now + airtime_ms))
            self._air_contended(
                link,
                frame,
                adversary.mobility.position(now / 1000.0),
                link.endpoints,
                rng,
                airtime_ms,
                lambda: False,
                adversary,
                band=link.band_at(now / 1000.0),
            )
            stats.tx_frames += 1
            stats.tx_airtime_s += airtime_ms / 1000.0
            spent = self._spent_events.pop(adversary.name, None)
            if spent is not None:
                spent.succeed()
            yield self.env.timeout(airtime_ms)
            off_s = off_time_s(adversary.duty_cycle, airtime_ms / 1000.0)
            radio.off_until_ms = self.env.now + off_s * 1000.0
        radio.sending = False

    def _flood_proc(
        self,
        src: str | Adversary,
        frame: Callable[[], bytes],
        rate_hz: float,
        start_s: float,
        duration_s: float,
        link: str | None,
    ):
        start_ms = start_s * 1000
        if start_ms > self.env.now:
            yield self.env.timeout(start_ms - self.env.now)
        interval_ms = 1000.0 / rate_hz
        end_ms = start_ms + duration_s * 1000
        while self.env.now < end_ms:
            self._inject_now(src, frame(), link)
            yield self.env.timeout(interval_ms)

    def _send_proc(self, src: str, dest: str, payload: bytes, at_s: float):
        target_ms = at_s * 1000
        if target_ms > self.env.now:
            yield self.env.timeout(target_ms - self.env.now)
        mac = wf.PyMac.BROADCAST if dest == "*" else self._states[dest].mac
        if self._states[src].up:
            self._states[src].driver.queue_local_send(mac, payload)

    def _wait_until(self, t_s: float):
        target_ms = t_s * 1000
        if target_ms > self.env.now:
            yield self.env.timeout(target_ms - self.env.now)

    def _fail_node_proc(self, node: str, at_s: float, recover_s: float | None):
        yield from self._wait_until(at_s)
        state = self._states[node]
        state.up = False
        # A new epoch from the moment power goes: anything in flight to or from
        # the dead router, or still queued on its radios, belongs to the old one.
        state.boot += 1
        state.hop_counter = state.replayed = 0
        state.inbox.clear()
        for (owner, link_name), radio in self._radios.items():
            if owner == node:
                self._stats(node, link_name).outage_losses += len(radio.queue)
                radio.queue.clear()
        if recover_s is None:
            return
        yield from self._wait_until(recover_s)
        state.driver = self._build_driver(
            state.node,
            state.mac,
            state.trickle,
            state.keepalive,
            state.interfaces,
            state.keypair,
            boot=state.boot,
        )
        state.up = True
        self._tick_node(node)

    def _fail_link_proc(self, link: str, at_s: float, recover_s: float | None):
        yield from self._wait_until(at_s)
        self._down_links.add(link)
        if recover_s is None:
            return
        yield from self._wait_until(recover_s)
        self._down_links.discard(link)

    def _stream_proc(
        self,
        flow: Flow,
        rate_hz: float,
        start_s: float,
        duration_s: float,
        payload_bytes: int,
        burst: int,
    ):
        yield from self._wait_until(start_s)
        interval_ms = 1000.0 / rate_hz
        count = round(duration_s * rate_hz)
        dest_mac = self._states[flow.dest].mac
        for tick in range(count):
            for seq in range(tick * burst, (tick + 1) * burst):
                # Recorded even when the source is down: the application tried,
                # and a packet that never left is as lost as one dropped en route.
                flow.record_sent(seq, self.env.now / 1000.0)
                src = self._states[flow.src]
                if src.up:
                    payload = encode_payload(flow.flow_id, seq).ljust(
                        payload_bytes, b"\0"
                    )
                    src.driver.queue_local_send(dest_mac, payload)
            yield self.env.timeout(interval_ms)

    def _sample_proc(self, interval_ms: int, recorder: Recorder):
        # Each `run` starts its own sampler for its own recorder; one left over
        # from an earlier `run` stops the moment a newer one takes over, or a
        # scenario run in segments would sample every instant once per segment.
        while self._recorder is recorder:
            t_s = self.env.now / 1000.0
            values = {name: probe(self) for name, probe in self._probes.items()}
            recorder.append(t_s, values)
            yield self.env.timeout(interval_ms)


def _wants_ack(frame: bytes) -> bool:
    """Whether `frame` is addressed to one radio, not to a group."""
    return len(frame) >= 6 and not frame[0] & 1


def _slots_counted(idle_ms: float, slot_ms: float, left: int) -> int:
    """Whole backoff slots, at most `left`, that `idle_ms` of quiet covers."""
    return min(left, max(0, math.floor(idle_ms / slot_ms + 1e-6)))


def _prune(radio: _Radio, now_ms: float, keep_ms: float) -> None:
    """Forget transmissions and receptions too old to overlap anything still
    on the air: anything that ended over `keep_ms` ago. A member passes its
    `longest_ms`, since a reception in progress started no longer ago than
    that; an adversary's radio also answers for its wiretaps' receptions,
    which it does not track, and keeps `_HISTORY_MS`."""
    horizon = now_ms - keep_ms
    if radio.tx_intervals and radio.tx_intervals[0][1] < horizon:
        radio.tx_intervals = [iv for iv in radio.tx_intervals if iv[1] >= horizon]
    if radio.receptions and radio.receptions[0].end_ms < horizon:
        radio.receptions = [r for r in radio.receptions if r.end_ms >= horizon]
