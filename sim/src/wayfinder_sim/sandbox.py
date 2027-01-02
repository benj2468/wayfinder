"""Run a browser-sandbox scenario file in the full simulator (design 42 §3.3).

The sandbox at `/sim/sandbox/` (`libs/wayfinder-sandbox`) and this simulator
read one versioned JSON document. A design built in the browser and exported
can be re-run here with every model this simulator has, and the parity test
(design 42 §5) runs the same file through both engines.

The format is the subset of `Simulation` the sandbox implements, and this
module maps each field onto the model the sandbox's engine ports:

- `radio` is one `FreeSpacePathLoss` channel on one shared `Link`, contended by a
  `Medium` with `FixedRate(bitrate_bps)`, no per-frame overhead, no duty cycle
  and a queue of 32 — the engine's `Medium` (`radio.rs`), whose airtime is
  `8 n / bitrate_bps` (design 42 §9 item 5). Its `tx_delay_ms` (default 10)
  is the link's `Link.tx_delay_s`.
- The run uses `Simulation(timing="arrival")`, the engine's only timing
  (design 50 §4): a node processes a frame when it arrives, and each frame
  waits `U(0, tx_delay_ms)` at the head of its radio's queue.
- `router` becomes every node's `Node.trickle` and
  `Node.tx_keepalive_interval_ms`.
- `nodes` sit at `(x, y, 0)`: the format is a flat plane.
- `jammers` are continuous wideband `Jammer`s at the radio's frequency,
  active over `[on_s, off_s)` (`off_s` null: to the end of the run).
- `streams` are `Simulation.stream`s that run from `start_s` to the end,
  sending as many packets as the engine does: one at every `start_s + k /
  rate_hz` (rounded to the engine's microsecond clock) strictly before
  `duration_s`, which is the ceiling of the product rather than
  `Simulation.stream`'s rounding of it.
- `events` are walked per node in time order (file order breaking ties, as
  the engine's event queue does) and become `Simulation.fail_node` windows.
  A kill of a node that is already off, or a revive of one that is on, does
  what the engine's `Event::Kill`/`Event::Revive` do: nothing, and a reboot.
  `fail_node` cannot reboot a live node in no time, so a reboot is a window
  of `REBOOT_S`, the engine's clock resolution. Events after `duration_s`
  are ignored.

Validation mirrors `Scenario::validate` (`libs/wayfinder-sandbox/src/
scenario.rs`): the same bounds, the same refusal of unknown fields and
non-finite numbers, repeated keys and numbers too large for an `f64`, the
same rules on names. A file the sandbox would refuse
is refused here, so a typo never runs silently in one engine and fails in the
other. A change to either side's bounds is a change to the pair.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from os import PathLike
from pathlib import Path
from typing import Any

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.interference import Jammer
from wayfinder_sim.link import Link
from wayfinder_sim.medium import ESP_NOW, WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.recorder import Recorder
from wayfinder_sim.scenario import FIXED_MACS, Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.traffic import Flow

SCHEMA_VERSION = 1
"""The only schema version this loader reads (`SCHEMA_VERSION`)."""
MAX_NODES = 64
MAX_JAMMERS = 8
MAX_STREAMS = 8
MAX_EVENTS = 4 * MAX_NODES
MAX_DURATION_S = 600.0
MAX_RATE_HZ = 100.0
MIN_BITRATE_BPS = 100.0
INTERVAL_MS_RANGE = (10, 600_000)
MAX_COORD_M = 100_000.0
MAX_TX_DELAY_MS = 100.0
POWER_DBM_RANGE = (-50.0, 60.0)
QUEUE_LIMIT = 32
"""Frames a radio holds before dropping (the engine's `QUEUE_LIMIT`)."""

REBOOT_S = 1e-6
"""How long a reboot of a live node keeps it off: one microsecond, the
engine's clock resolution, where its `Event::Revive` swaps the router in no
time at all."""

_U64_MAX = 2**64 - 1

# Each object's fields: name -> (required, default). Anything else is refused
# (`#[serde(deny_unknown_fields)]` on every struct in `scenario.rs`).
_REQUIRED = object()
_SCENARIO_FIELDS = {
    "schema": _REQUIRED,
    "seed": _REQUIRED,
    "duration_s": _REQUIRED,
    "radio": _REQUIRED,
    "router": _REQUIRED,
    "nodes": _REQUIRED,
    "jammers": [],
    "streams": [],
    "events": [],
    "mac_seed": None,
}
_RADIO_FIELDS = {
    "tx_power_dbm": _REQUIRED,
    "max_range_m": _REQUIRED,
    "freq_hz": _REQUIRED,
    "bitrate_bps": _REQUIRED,
    "capture_db": _REQUIRED,
    "noise_sigma_db": 1.5,
    "delivery_steepness": 0.3,
    "tx_delay_ms": 10.0,
    "csma": None,
}
_CSMA = {"wifi-6m": WIFI_6M, "esp-now": ESP_NOW}
"""`radio.csma`'s names (the engine's `CsmaPreset`)."""
_ROUTER_FIELDS = {"trickle_ms": _REQUIRED, "keepalive_ms": None}
_NODE_FIELDS = {"name": _REQUIRED, "x": _REQUIRED, "y": _REQUIRED}
_JAMMER_FIELDS = {
    "x": _REQUIRED,
    "y": _REQUIRED,
    "power_dbm": _REQUIRED,
    "on_s": 0.0,
    "off_s": None,
}
_STREAM_FIELDS = {
    "src": _REQUIRED,
    "dst": _REQUIRED,
    "rate_hz": _REQUIRED,
    "start_s": 0.0,
}
_EVENT_FIELDS = {"at_s": _REQUIRED, "kill": None, "revive": None}


@dataclass
class SandboxRun:
    """A scenario file, built and ready to run.

    `flows` are the file's `streams`, in order. `channel` and `medium` are
    the one link's models, kept so a caller (the parity test) can see what
    the radio was mapped onto."""

    simulation: Simulation
    flows: tuple[Flow, ...]
    duration_s: float
    channel: FreeSpacePathLoss
    medium: Medium

    def run(self, *, sample_interval_ms: int = 50) -> Recorder:
        """Run the simulation to the scenario's `duration_s`."""
        return self.simulation.run(
            self.duration_s, sample_interval_ms=sample_interval_ms
        )


def load(path: str | PathLike[str]) -> SandboxRun:
    """Read and build the scenario file at `path`."""
    return loads(Path(path).read_text())


def loads(text: str) -> SandboxRun:
    """Parse and build a scenario document. Refuses `NaN` and `Infinity`
    tokens, which Python's `json` accepts and JSON (and `serde_json`) does
    not, and a key repeated within one object, which Python's `json` resolves
    to its last value and `serde_json` refuses as a duplicate field."""

    def refuse_constant(token: str) -> Any:
        raise ValueError(f"not a valid scenario: {token} is not a JSON number")

    def refuse_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"not a valid scenario: duplicate field {key!r}")
            out[key] = value
        return out

    try:
        doc = json.loads(
            text, parse_constant=refuse_constant, object_pairs_hook=refuse_repeats
        )
    except json.JSONDecodeError as e:
        raise ValueError(f"not a valid scenario: {e}") from e
    return parse(doc)


def parse(doc: Any, *, mesh: Mesh | None = None) -> SandboxRun:
    """Validate a decoded scenario document and build its `Simulation`.
    Raises `ValueError` naming the field at fault.

    `mesh`, when given, makes it the twin of the engine's `Engine::signed`:
    every node is enrolled under `mesh`, signs its OGMs and refuses anyone
    unenrolled. The file carries no key, so the caller brings the root."""
    scenario = _validate(doc)
    radio = scenario["radio"]
    router = scenario["router"]

    channel = FreeSpacePathLoss(
        freq_hz=radio["freq_hz"],
        tx_power_dbm=radio["tx_power_dbm"],
        max_range_m=radio["max_range_m"],
        noise_sigma_db=radio["noise_sigma_db"],
        delivery_steepness=radio["delivery_steepness"],
    )
    medium = Medium(
        FixedRate(radio["bitrate_bps"]),
        capture_db=radio["capture_db"],
        duty_cycle=1.0,
        queue_limit=QUEUE_LIMIT,
        csma=_CSMA[radio["csma"]] if radio["csma"] is not None else None,
    )
    trickle = (router["trickle_ms"][0], router["trickle_ms"][1])
    nodes = [
        Node(
            n["name"],
            mobility=Static(Vec3(n["x"], n["y"], 0.0)),
            trickle=trickle,
            tx_keepalive_interval_ms=router["keepalive_ms"],
            credential=Credential() if mesh is not None else None,
        )
        for n in scenario["nodes"]
    ]
    names = [n.name for n in nodes]
    # A `Link` needs two endpoints; a field of none or one has no channel at
    # all, which is what the engine's medium amounts to there too.
    links = (
        [
            Link(
                tuple(names),
                channel,
                medium=medium,
                tx_delay_s=radio["tx_delay_ms"] / 1000.0,
            )
        ]
        if len(names) >= 2
        else []
    )
    sim = Simulation(
        nodes,
        links,
        seed=scenario["seed"],
        mesh=mesh,
        timing="arrival",
        # The Rust engine numbers a file's MACs from one unless it says otherwise.
        mac_seed=FIXED_MACS if scenario["mac_seed"] is None else scenario["mac_seed"],
    )

    duration_s = scenario["duration_s"]
    for i, j in enumerate(scenario["jammers"]):
        off_s = j["off_s"] if j["off_s"] is not None else math.inf
        sim.add_jammer(
            Jammer(
                name=f"jammer{i}",
                mobility=Static(Vec3(j["x"], j["y"], 0.0)),
                power_dbm=j["power_dbm"],
                freq_hz=radio["freq_hz"],
                active=(j["on_s"], off_s),
            )
        )

    flows = tuple(
        sim.stream(
            s["src"],
            s["dst"],
            rate_hz=s["rate_hz"],
            start_s=s["start_s"],
            duration_s=_stream_sends(s["start_s"], s["rate_hz"], duration_s)
            / s["rate_hz"],
        )
        for s in scenario["streams"]
    )

    for name, windows in _failure_windows(scenario["events"], duration_s).items():
        for at_s, recover_s in windows:
            sim.fail_node(name, at_s=at_s, recover_s=recover_s)

    return SandboxRun(
        simulation=sim,
        flows=flows,
        duration_s=duration_s,
        channel=channel,
        medium=medium,
    )


def _round_us(seconds: float) -> int:
    """The engine's `secs_to_us`: `libm::round`, which rounds a half away
    from zero where Python's `round` rounds it to even."""
    return math.floor(seconds * 1e6 + 0.5)


def _stream_sends(start_s: float, rate_hz: float, duration_s: float) -> int:
    """How many packets the engine's stream sends: one at every `start_us +
    round_us(k / rate_hz)` strictly before `round_us(duration_s)`.

    Handed to `Simulation.stream` as `count / rate_hz` seconds, whose own
    `round(duration × rate)` gives back exactly `count`."""
    start_us, end_us = _round_us(start_s), _round_us(duration_s)
    if start_us >= end_us:
        return 0
    # Start from the real-number answer, then settle the microsecond
    # rounding at the edge against the engine's own test.
    count = math.ceil((end_us - start_us) * rate_hz / 1e6)
    while count > 0 and start_us + _round_us((count - 1) / rate_hz) >= end_us:
        count -= 1
    while start_us + _round_us(count / rate_hz) < end_us:
        count += 1
    return count


def _failure_windows(
    events: list[dict[str, Any]], duration_s: float
) -> dict[str, list[tuple[float, float | None]]]:
    """Walk each node's events as the engine applies them and return its off
    windows, `(at_s, recover_s)` with `None` for "never comes back"."""
    in_order = sorted(
        (e for e in events if e["at_s"] <= duration_s),
        key=lambda e: e["at_s"],  # stable: file order breaks ties
    )
    windows: dict[str, list[tuple[float, float | None]]] = {}
    for event in in_order:
        t = event["at_s"]
        if event["kill"] is not None:
            node = windows.setdefault(event["kill"], [])
            if node and node[-1][1] is None:
                continue  # already off
            if node and node[-1][1] is not None and node[-1][1] > t:
                # A reboot still in progress at this instant: the kill
                # lands after it, so the node simply stays off.
                node[-1] = (node[-1][0], None)
                continue
            node.append((t, None))
        else:
            node = windows.setdefault(event["revive"], [])
            if node and node[-1][1] is None:
                # Off: come back now (or, if it went off this very instant,
                # after the shortest outage `fail_node` can express).
                start = node[-1][0]
                node[-1] = (start, max(t, start + REBOOT_S))
            elif node and node[-1][1] is not None and node[-1][1] > t:
                continue  # already rebooting at this instant
            else:
                node.append((t, t + REBOOT_S))  # a reboot of a live node
    return windows


# --- validation (`Scenario::validate`) -------------------------------------


def _fail(message: str) -> ValueError:
    return ValueError(message)


def _fields(obj: Any, spec: dict[str, Any], what: str) -> dict[str, Any]:
    """`obj` as a dict of exactly `spec`'s fields, defaults filled in."""
    if not isinstance(obj, Mapping):
        raise _fail(f"not a valid scenario: {what} must be an object")
    unknown = sorted(set(obj) - set(spec))
    if unknown:
        raise _fail(f"not a valid scenario: unknown field {unknown[0]!r} in {what}")
    out = {}
    for key, default in spec.items():
        if key in obj:
            out[key] = obj[key]
        elif default is _REQUIRED:
            raise _fail(f"not a valid scenario: missing field {key!r} in {what}")
        else:
            out[key] = _copy_default(default)
    return out


def _copy_default(default: Any) -> Any:
    return list(default) if isinstance(default, list) else default


def _list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise _fail(f"not a valid scenario: {field} must be a list")
    return value


def _number(value: Any, field: str) -> float:
    """A JSON number as `f64` would take it: no booleans, no strings."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _fail(f"not a valid scenario: {field} must be a number")
    try:
        return float(value)
    except OverflowError:
        # A JSON integer past `f64`'s range: `serde_json` refuses it as out
        # of range, rather than reading it as infinity.
        raise _fail(f"not a valid scenario: {field} is out of range") from None


def _integer(value: Any, field: str, lo: int, hi: int) -> int:
    """A JSON integer as a Rust unsigned integer would take it."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise _fail(f"not a valid scenario: {field} must be an integer")
    if not lo <= value <= hi:
        raise _fail(f"not a valid scenario: {field} {value} is out of range")
    return value


def _name(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise _fail(f"not a valid scenario: {field} must be a string")
    return value


def _within(field: str, value: Any, lo: float, hi: float) -> float:
    """`value` must be a finite number in `[lo, hi]`."""
    v = _number(value, field)
    if not math.isfinite(v):
        raise _fail(f"{field} must be a finite number")
    if not lo <= v <= hi:
        raise _fail(f"{field} {v} must be between {lo} and {hi}")
    return v


def _position(what: str, x: Any, y: Any) -> tuple[float, float]:
    return (
        _within(f"{what}'s x", x, -MAX_COORD_M, MAX_COORD_M),
        _within(f"{what}'s y", y, -MAX_COORD_M, MAX_COORD_M),
    )


def _validate(doc: Any) -> dict[str, Any]:
    """The checked scenario, numbers as floats and defaults filled in."""
    s = _fields(doc, _SCENARIO_FIELDS, "the scenario")
    s["schema"] = _integer(s["schema"], "schema", 0, 2**32 - 1)
    if s["schema"] != SCHEMA_VERSION:
        raise _fail(
            f"schema {s['schema']} is not supported "
            f"(this loader reads schema {SCHEMA_VERSION})"
        )
    s["seed"] = _integer(s["seed"], "seed", 0, _U64_MAX)
    if s["mac_seed"] is not None:
        s["mac_seed"] = _integer(s["mac_seed"], "mac_seed", 0, _U64_MAX)
    s["duration_s"] = _within("duration_s", s["duration_s"], 0.0, MAX_DURATION_S)
    if s["duration_s"] <= 0.0:
        raise _fail("duration_s must be positive")
    s["radio"] = _radio(s["radio"])
    s["router"] = _router(s["router"])

    nodes = [_fields(n, _NODE_FIELDS, "a node") for n in _list(s["nodes"], "nodes")]
    jammers = [
        _fields(j, _JAMMER_FIELDS, "a jammer") for j in _list(s["jammers"], "jammers")
    ]
    streams = [
        _fields(t, _STREAM_FIELDS, "a stream") for t in _list(s["streams"], "streams")
    ]
    events = [
        _fields(e, _EVENT_FIELDS, "an event") for e in _list(s["events"], "events")
    ]

    if len(nodes) > MAX_NODES:
        raise _fail(
            f"{len(nodes)} nodes is too many: the sandbox runs up to {MAX_NODES} nodes"
        )
    names: set[str] = set()
    for node in nodes:
        name = _name(node["name"], "a node's name")
        if not name:
            raise _fail("a node has an empty name")
        if name in names:
            raise _fail(f"duplicate node name {name!r}")
        names.add(name)
        node["x"], node["y"] = _position(name, node["x"], node["y"])

    def known(role: str, value: Any) -> str:
        name = _name(value, f"{role}'s node")
        if name not in names:
            raise _fail(f"{role} names node {name!r}, which does not exist")
        return name

    if len(jammers) > MAX_JAMMERS:
        raise _fail(
            f"{len(jammers)} jammers is too many: "
            f"the sandbox runs up to {MAX_JAMMERS} jammers"
        )
    for jammer in jammers:
        jammer["x"], jammer["y"] = _position("a jammer", jammer["x"], jammer["y"])
        jammer["power_dbm"] = _within(
            "jammer power_dbm", jammer["power_dbm"], *POWER_DBM_RANGE
        )
        jammer["on_s"] = _within("jammer on_s", jammer["on_s"], 0.0, math.inf)
        if jammer["off_s"] is not None:
            jammer["off_s"] = _within("jammer off_s", jammer["off_s"], 0.0, math.inf)
            if jammer["off_s"] <= jammer["on_s"]:
                raise _fail("a jammer's off_s must be after its on_s")

    if len(streams) > MAX_STREAMS:
        raise _fail(
            f"{len(streams)} streams is too many: "
            f"the sandbox runs up to {MAX_STREAMS} streams"
        )
    for stream in streams:
        stream["src"] = known("a stream", stream["src"])
        stream["dst"] = known("a stream", stream["dst"])
        stream["rate_hz"] = _within(
            "stream rate_hz", stream["rate_hz"], 0.0, MAX_RATE_HZ
        )
        if stream["rate_hz"] <= 0.0:
            raise _fail("a stream's rate_hz must be positive")
        stream["start_s"] = _within("stream start_s", stream["start_s"], 0.0, math.inf)

    if len(events) > MAX_EVENTS:
        raise _fail(
            f"{len(events)} events is too many: "
            f"the sandbox runs up to {MAX_EVENTS} events"
        )
    for event in events:
        event["at_s"] = _within("event at_s", event["at_s"], 0.0, math.inf)
        kill, revive = event["kill"], event["revive"]
        if (kill is None) == (revive is None):
            raise _fail("an event must name exactly one of kill or revive")
        if kill is not None:
            event["kill"] = known("an event", kill)
        else:
            event["revive"] = known("an event", revive)

    s.update(nodes=nodes, jammers=jammers, streams=streams, events=events)
    return s


def _radio(obj: Any) -> dict[str, Any]:
    r = _fields(obj, _RADIO_FIELDS, "radio")
    r["tx_power_dbm"] = _within(
        "radio tx_power_dbm", r["tx_power_dbm"], *POWER_DBM_RANGE
    )
    r["max_range_m"] = _within(
        "radio max_range_m", r["max_range_m"], 0.0, 4.0 * MAX_COORD_M
    )
    r["freq_hz"] = _within("radio freq_hz", r["freq_hz"], 1e3, 1e12)
    r["bitrate_bps"] = _within(
        "radio bitrate_bps", r["bitrate_bps"], MIN_BITRATE_BPS, 1e10
    )
    r["capture_db"] = _within("radio capture_db", r["capture_db"], 0.0, 60.0)
    r["noise_sigma_db"] = _within(
        "radio noise_sigma_db", r["noise_sigma_db"], 0.0, 30.0
    )
    r["delivery_steepness"] = _within(
        "radio delivery_steepness", r["delivery_steepness"], 0.0, 10.0
    )
    r["tx_delay_ms"] = _within(
        "radio tx_delay_ms", r["tx_delay_ms"], 0.0, MAX_TX_DELAY_MS
    )
    if r["csma"] is not None:
        if r["csma"] not in tuple(_CSMA):
            raise _fail(f"radio csma {r['csma']!r} is not one of {tuple(_CSMA)!r}")
        if r["tx_delay_ms"] > 0.0:
            raise _fail(
                "radio tx_delay_ms must be 0 with csma, whose random backoff "
                "replaces it"
            )
    if r["max_range_m"] <= 0.0 or r["delivery_steepness"] <= 0.0:
        raise _fail("radio max_range_m and delivery_steepness must be positive")
    return r


def _router(obj: Any) -> dict[str, Any]:
    r = _fields(obj, _ROUTER_FIELDS, "router")
    trickle = _list(r["trickle_ms"], "router trickle_ms")
    if len(trickle) != 2:
        raise _fail("not a valid scenario: router trickle_ms must be [i_min, i_max]")
    i_min = _integer(trickle[0], "router trickle_ms", 0, _U64_MAX)
    i_max = _integer(trickle[1], "router trickle_ms", 0, _U64_MAX)
    lo, hi = INTERVAL_MS_RANGE
    if not lo <= i_min <= i_max <= hi:
        raise _fail(
            f"router trickle_ms [{i_min}, {i_max}] must satisfy "
            f"{lo} <= i_min <= i_max <= {hi}"
        )
    r["trickle_ms"] = [i_min, i_max]
    if r["keepalive_ms"] is not None:
        k = _integer(r["keepalive_ms"], "router keepalive_ms", 0, _U64_MAX)
        if not lo <= k <= hi:
            raise _fail(f"router keepalive_ms {k} must be between {lo} and {hi}")
        r["keepalive_ms"] = k
    return r
