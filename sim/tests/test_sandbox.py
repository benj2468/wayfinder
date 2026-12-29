"""Pins `wayfinder_sim.sandbox`: a design 42 scenario file, run by the Python
simulator.

The browser sandbox (`libs/wayfinder-sandbox`) and this loader read the same
schema-1 JSON document (design 42 §3.3). These tests pin the loader's half of
that contract: it reads every field the format defines, maps each onto the
`Simulation` model the sandbox's engine ports, and refuses what the engine's
`Scenario::validate` refuses, so a typo or a hand-edited NaN never runs
silently here when it would be rejected there.
"""

from __future__ import annotations

import copy
import json
import math
from typing import Any

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Vec3
from wayfinder_sim.sandbox import load, loads, parse
from wayfinder_sim.traffic import Flow

SPACING_M = 450.0
"""Adjacent nodes hear each other well; two apart (900 m) is past the range
cut-off, so a line is a real multi-hop path."""


def doc(**overrides: Any) -> dict[str, Any]:
    """A small valid scenario: a line of three with one stream end to end."""
    base = {
        "schema": 1,
        "seed": 7,
        "duration_s": 70,
        "radio": {
            "tx_power_dbm": 24,
            "max_range_m": 700,
            "freq_hz": 2.4e9,
            "bitrate_bps": 250000,
            "capture_db": 6,
            "delivery_steepness": 1.0,
        },
        "router": {"trickle_ms": [200, 2000], "keepalive_ms": None},
        "nodes": [
            {"name": "a", "x": 0, "y": 0},
            {"name": "b", "x": SPACING_M, "y": 0},
            {"name": "c", "x": 2 * SPACING_M, "y": 0},
        ],
        "jammers": [],
        "streams": [{"src": "a", "dst": "c", "rate_hz": 10, "start_s": 5}],
        "events": [],
    }
    base.update(overrides)
    return base


def ratio(flow: Flow, start_s: float, end_s: float) -> float:
    """`flow`'s delivery ratio over a window that must have seen traffic."""
    r = flow.delivery_ratio(start_s, end_s)
    assert r is not None, f"nothing was sent in [{start_s}, {end_s}]"
    return r


# --- mapping -------------------------------------------------------------


def test_nodes_sit_where_the_file_puts_them():
    run = parse(doc())
    sim = run.simulation
    assert sim.node_names == ("a", "b", "c")
    assert sim.position("b") == Vec3(SPACING_M, 0.0, 0.0)
    assert sim.distance("a", "c") == pytest.approx(2 * SPACING_M)
    assert run.duration_s == 70


def test_the_radio_maps_onto_free_space_path_loss_and_a_fixed_rate_medium():
    run = parse(doc())
    assert run.channel == FreeSpacePathLoss(
        freq_hz=2.4e9,
        tx_power_dbm=24.0,
        max_range_m=700.0,
        noise_sigma_db=1.5,
        delivery_steepness=1.0,
    )
    # No per-frame overhead and no duty cycle: phase 1's airtime is
    # `8 n / bitrate_bps` (design 42 §9 item 5), queue 32 as the engine's.
    assert run.medium == Medium(
        FixedRate(250000.0), capture_db=6.0, duty_cycle=1.0, queue_limit=32
    )


def test_noise_and_steepness_default_to_the_channel_models_own():
    d = doc()
    del d["radio"]["delivery_steepness"]
    run = parse(d)
    assert run.channel.noise_sigma_db == FreeSpacePathLoss().noise_sigma_db == 1.5
    assert (
        run.channel.delivery_steepness == FreeSpacePathLoss().delivery_steepness == 0.3
    )


def test_a_stream_delivers_across_the_line():
    run = parse(doc(duration_s=30))
    run.run()
    (flow,) = run.flows
    assert (flow.src, flow.dest) == ("a", "c")
    assert ratio(flow, 15, 30) >= 0.9


def test_a_stream_runs_until_the_end_of_the_scenario():
    run = parse(doc(duration_s=30))
    run.run()
    (flow,) = run.flows
    # 10 Hz from 5 s to 30 s.
    assert len(flow.sent) == 250


def test_a_killed_relay_cuts_the_line_and_its_revival_heals_it():
    events = [{"at_s": 20, "kill": "b"}, {"at_s": 40, "revive": "b"}]
    run = parse(doc(events=events))
    run.run()
    (flow,) = run.flows
    assert ratio(flow, 10, 19) >= 0.9
    # The only path is through b, so nothing crosses while it is off.
    assert ratio(flow, 21, 39) == 0.0
    assert ratio(flow, 55, 69) >= 0.9


def test_reviving_a_node_that_is_up_reboots_it():
    # The engine's `Event::Revive` on a live node swaps in a fresh router.
    run = parse(doc(events=[{"at_s": 20, "revive": "b"}]))
    sim = run.simulation
    sim.run(19.9)
    before = sim.driver("b")
    assert sim.has_route("b", "a")
    sim.run(20.01)
    assert sim.is_up("b")
    assert sim.driver("b") is not before
    assert not sim.has_route("b", "a")


def test_a_kill_and_a_revive_at_the_same_instant_reboot_the_node():
    events = [{"at_s": 20, "kill": "b"}, {"at_s": 20, "revive": "b"}]
    run = parse(doc(events=events))
    sim = run.simulation
    sim.run(19.9)
    before = sim.driver("b")
    sim.run(20.01)
    assert sim.is_up("b")
    assert sim.driver("b") is not before


def test_a_revive_then_a_kill_at_the_same_instant_leaves_the_node_off():
    # File order breaks the tie, as the engine's event queue does.
    events = [{"at_s": 20, "revive": "b"}, {"at_s": 20, "kill": "b"}]
    run = parse(doc(events=events))
    run.simulation.run(25)
    assert not run.simulation.is_up("b")


def test_repeated_kills_and_a_revive_of_a_live_node_are_harmless():
    events = [
        {"at_s": 10, "kill": "b"},
        {"at_s": 12, "kill": "b"},
        {"at_s": 20, "revive": "b"},
        {"at_s": 30, "revive": "b"},
        {"at_s": 40, "kill": "b"},
    ]
    run = parse(doc(events=events))
    sim = run.simulation
    sim.run(15)
    assert not sim.is_up("b")
    sim.run(25)
    assert sim.is_up("b")
    sim.run(45)
    assert not sim.is_up("b")


def test_events_after_the_end_are_ignored():
    run = parse(doc(duration_s=30, events=[{"at_s": 300, "kill": "b"}]))
    run.run()
    assert run.simulation.is_up("b")


def test_a_jammer_on_a_receiver_silences_it_only_inside_its_window():
    # 0 dBm on top of b drowns a's frames at b (-40 dBm against about
    # -69 dBm) but sits 24 dB under b's frames at a, so a keeps its route.
    jammers = [{"x": SPACING_M, "y": 0, "power_dbm": 0, "on_s": 20, "off_s": 30}]
    streams = [{"src": "a", "dst": "b", "rate_hz": 10, "start_s": 5}]
    run = parse(doc(duration_s=45, jammers=jammers, streams=streams))
    run.run()
    (flow,) = run.flows
    assert ratio(flow, 10, 19) >= 0.9
    assert ratio(flow, 21, 29) <= 0.05
    assert ratio(flow, 35, 44) >= 0.9
    assert run.simulation.radio_stats("b").jammed > 0
    assert run.simulation.radio_stats("a").jammed == 0


def test_a_jammer_without_off_stays_on():
    jammers = [{"x": SPACING_M, "y": 0, "power_dbm": 0, "on_s": 20}]
    streams = [{"src": "a", "dst": "b", "rate_hz": 10, "start_s": 5}]
    run = parse(doc(duration_s=45, jammers=jammers, streams=streams))
    run.run()
    assert ratio(run.flows[0], 35, 44) <= 0.05


def test_keepalives_are_passed_to_every_node():
    d = doc()
    d["router"]["keepalive_ms"] = 500
    run = parse(d)
    run.simulation.run(10)
    # A keep-alive-sending router runs the same; this pins that the loader
    # accepted it rather than how often a frame goes out.
    assert run.simulation.has_route("a", "c")


def test_the_same_seed_gives_the_same_run():
    def delivered(seed: int) -> list[int]:
        run = parse(doc(seed=seed, duration_s=30))
        run.run()
        return sorted(run.flows[0].received)

    assert delivered(3) == delivered(3)


@pytest.mark.parametrize(
    "nodes",
    [[], [{"name": "solo", "x": 0, "y": 0}]],
    ids=["no nodes", "one node"],
)
def test_a_field_too_small_for_a_link_still_runs(nodes):
    run = parse(doc(nodes=nodes, streams=[]))
    run.run()
    assert run.simulation.node_names == tuple(n["name"] for n in nodes)


@pytest.mark.parametrize(
    ("duration_s", "rate_hz", "start_s", "sent"),
    [
        # The engine sends at every `start + k / rate` strictly before the
        # end: the ceiling of the product, not its rounding.
        (10.04, 10, 0, 101),
        (10, 3, 0.25, 30),
        # A whole product sends exactly that many.
        (10, 10, 0, 100),
        (1, 3, 0, 3),
    ],
)
def test_a_stream_sends_as_many_packets_as_the_engine(
    duration_s, rate_hz, start_s, sent
):
    streams = [{"src": "a", "dst": "c", "rate_hz": rate_hz, "start_s": start_s}]
    run = parse(doc(duration_s=duration_s, streams=streams))
    run.run()
    assert len(run.flows[0].sent) == sent


def test_a_stream_that_starts_after_the_end_sends_nothing():
    streams = [{"src": "a", "dst": "c", "rate_hz": 10, "start_s": 100}]
    run = parse(doc(duration_s=30, streams=streams))
    run.run()
    assert run.flows[0].sent == []


def test_load_and_loads_read_the_same_document(tmp_path):
    text = json.dumps(doc(duration_s=5))
    path = tmp_path / "line.scenario.json"
    path.write_text(text)
    assert load(path).simulation.node_names == loads(text).simulation.node_names


def test_the_design_docs_example_parses():
    # Design 42 §3.3's example, with its elided node list filled in.
    example = {
        "schema": 1,
        "seed": 7,
        "duration_s": 120,
        "radio": {
            "tx_power_dbm": 24,
            "max_range_m": 700,
            "freq_hz": 2.4e9,
            "bitrate_bps": 250000,
            "capture_db": 6,
            "noise_sigma_db": 1.5,
            "delivery_steepness": 0.3,
        },
        "router": {"trickle_ms": [1000, 8000], "keepalive_ms": None},
        "nodes": [
            {"name": "hq", "x": 0, "y": 0},
            {"name": "n12", "x": 450, "y": 0},
            {"name": "team", "x": 900, "y": 0},
        ],
        "jammers": [{"x": 450, "y": 0, "power_dbm": 20, "on_s": 30, "off_s": None}],
        "streams": [{"src": "team", "dst": "hq", "rate_hz": 10, "start_s": 20}],
        "events": [{"at_s": 60, "kill": "n12"}, {"at_s": 120, "revive": "n12"}],
    }
    assert parse(example).simulation.node_names == ("hq", "n12", "team")


# --- validation: what `Scenario::validate` refuses ------------------------


def _set(path: str, value: Any):
    """A mutation of `doc()` that sets the field at dotted `path`."""

    def mutate(d: dict[str, Any]) -> None:
        *parents, last = path.split(".")
        target: Any = d
        for key in parents:
            target = target[int(key)] if isinstance(target, list) else target[key]
        if isinstance(target, list):
            target[int(last)] = value
        else:
            target[last] = value

    return mutate


def _del(path: str):
    def mutate(d: dict[str, Any]) -> None:
        *parents, last = path.split(".")
        target: Any = d
        for key in parents:
            target = target[int(key)] if isinstance(target, list) else target[key]
        del target[last]

    return mutate


JAMMER = {"x": 0, "y": 0, "power_dbm": 0, "on_s": 0, "off_s": None}

REFUSED = {
    "unknown top-level field": (_set("colour", "red"), "colour"),
    "unknown radio field": (_set("radio.tx_power", 3), "tx_power"),
    "unknown router field": (_set("router.trickle", [1, 2]), "trickle"),
    "unknown node field": (_set("nodes.0.z", 2), "z"),
    "unknown stream field": (_set("streams.0.stop_s", 9), "stop_s"),
    "unknown event field": (_set("events", [{"at_s": 1, "stop": "b"}]), "stop"),
    "unknown jammer field": (_set("jammers", [{**JAMMER, "band": 1}]), "band"),
    "missing seed": (_del("seed"), "seed"),
    "missing radio field": (_del("radio.capture_db"), "capture_db"),
    "missing node name": (_del("nodes.0.name"), "name"),
    "schema 2": (_set("schema", 2), "schema"),
    "schema as a string": (_set("schema", "1"), "schema"),
    "negative seed": (_set("seed", -1), "seed"),
    "fractional seed": (_set("seed", 1.5), "seed"),
    "zero duration": (_set("duration_s", 0), "duration_s"),
    "too long": (_set("duration_s", 601), "duration_s"),
    "nan duration": (_set("duration_s", math.nan), "duration_s"),
    "infinite x": (_set("nodes.0.x", math.inf), "x"),
    "far away": (_set("nodes.0.x", 100_001), "x"),
    "boolean x": (_set("nodes.0.x", True), "x"),
    "loud radio": (_set("radio.tx_power_dbm", 61), "tx_power_dbm"),
    "zero range": (_set("radio.max_range_m", 0), "max_range_m"),
    "low frequency": (_set("radio.freq_hz", 10), "freq_hz"),
    "slow radio": (_set("radio.bitrate_bps", 99), "bitrate_bps"),
    "huge capture": (_set("radio.capture_db", 61), "capture_db"),
    "unknown csma": (_set("radio.csma", "wifi-7"), "csma"),
    "csma that is not a name": (_set("radio.csma", ["wifi-6m"]), "csma"),
    "csma with the default delay": (_set("radio.csma", "wifi-6m"), "tx_delay_ms"),
    "huge noise": (_set("radio.noise_sigma_db", 31), "noise_sigma_db"),
    "flat waterfall": (_set("radio.delivery_steepness", 0), "delivery_steepness"),
    "trickle backwards": (_set("router.trickle_ms", [2000, 200]), "trickle_ms"),
    "trickle too fast": (_set("router.trickle_ms", [5, 200]), "trickle_ms"),
    "trickle of three": (_set("router.trickle_ms", [1, 2, 3]), "trickle_ms"),
    "keepalive too fast": (_set("router.keepalive_ms", 9), "keepalive_ms"),
    "empty name": (_set("nodes.0.name", ""), "empty name"),
    "duplicate name": (_set("nodes.1.name", "a"), "duplicate"),
    "too many nodes": (
        _set("nodes", [{"name": f"n{i}", "x": 0, "y": 0} for i in range(65)]),
        "nodes",
    ),
    "stream to nowhere": (_set("streams.0.dst", "z"), "does not exist"),
    "silent stream": (_set("streams.0.rate_hz", 0), "rate_hz"),
    "fast stream": (_set("streams.0.rate_hz", 101), "rate_hz"),
    "too many streams": (
        _set("streams", [{"src": "a", "dst": "b", "rate_hz": 1}] * 9),
        "streams",
    ),
    "too many jammers": (_set("jammers", [JAMMER] * 9), "jammers"),
    "loud jammer": (_set("jammers", [{**JAMMER, "power_dbm": 61}]), "power_dbm"),
    "jammer off before on": (
        _set("jammers", [{**JAMMER, "on_s": 5, "off_s": 5}]),
        "off_s",
    ),
    "event naming both": (
        _set("events", [{"at_s": 1, "kill": "a", "revive": "a"}]),
        "exactly one",
    ),
    "event naming neither": (_set("events", [{"at_s": 1}]), "exactly one"),
    "event for a stranger": (
        _set("events", [{"at_s": 1, "kill": "z"}]),
        "does not exist",
    ),
    "negative event time": (_set("events", [{"at_s": -1, "kill": "a"}]), "at_s"),
    "too many events": (_set("events", [{"at_s": 1, "kill": "a"}] * 257), "events"),
    "nodes not a list": (_set("nodes", {"a": 1}), "nodes"),
}


@pytest.mark.parametrize("mutate, mentions", REFUSED.values(), ids=REFUSED.keys())
def test_a_scenario_the_engine_refuses_is_refused_here(mutate, mentions):
    d = copy.deepcopy(doc())
    mutate(d)
    with pytest.raises(ValueError, match=mentions):
        parse(d)


def test_loads_refuses_text_that_is_not_json():
    with pytest.raises(ValueError, match="not a valid scenario"):
        loads("{not json")


def test_loads_refuses_nan_spelled_in_the_text():
    # Python's json module accepts the non-standard `NaN` token; serde_json
    # does not, and neither may this loader.
    text = json.dumps(doc()).replace('"duration_s": 70', '"duration_s": NaN')
    with pytest.raises(ValueError):
        loads(text)


@pytest.mark.parametrize(
    "text",
    [
        '{"schema": 1, "seed": 7, "seed": 8}',
        '{"schema": 1, "radio": {"freq_hz": 1, "freq_hz": 2}}',
    ],
)
def test_loads_refuses_a_repeated_key(text):
    # `serde_json` refuses a duplicate field; Python's json keeps the last.
    with pytest.raises(ValueError, match="duplicate field"):
        loads(text)


def test_loads_refuses_an_integer_too_large_for_a_float():
    huge = "1" + "0" * 400
    text = json.dumps(doc()).replace('"duration_s": 70', f'"duration_s": {huge}')
    with pytest.raises(ValueError, match="duration_s"):
        loads(text)
