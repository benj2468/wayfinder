"""Pins the sandbox page's presets (`www/sim/sandbox/presets/`) to the lab.

The page's default preset is the lab's failover grid (design 42 §3.4), so a
visitor who presses Run sees the scene the lab measured. These tests keep the
two from drifting: the grid, the radio, the schedule, the stream and the
failure times in `kill-a-relay.json` are `sim/scenarios/failover.py`'s, and
`jam-the-gateway.json` is the same field with a jammer instead of a kill.
Every preset must also load in this simulator, since "export" promises that a
sandbox design re-runs here.

What the presets *show* (the reroute, the jam, the line's outage) is checked
by running them through the sandbox's own engine, in
`libs/wayfinder-sandbox/tests/presets.rs`.

The one deliberate difference from the lab: the lab's failover runs on an
ideal channel with no airtime, and the sandbox always has a medium, so the
presets set a 10 Mb/s radio, fast enough that collisions do not swamp the
story (the test below bounds it).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.sandbox import load

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))
import failover

PRESETS = Path(__file__).resolve().parents[2] / "www" / "sim" / "sandbox" / "presets"
NAMES = ("kill-a-relay", "jam-the-gateway", "line-of-relays")


def preset(name: str) -> dict[str, Any]:
    return json.loads((PRESETS / f"{name}.json").read_text())


def test_the_preset_directory_holds_exactly_the_presets_tested() -> None:
    assert sorted(p.stem for p in PRESETS.glob("*.json")) == sorted(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_every_preset_loads_in_the_full_simulator(name: str) -> None:
    run = load(PRESETS / f"{name}.json")
    assert len(run.flows) == 1


def test_kill_a_relay_is_the_failover_grid() -> None:
    doc = preset("kill-a-relay")
    grid = {
        failover.node_name(r, c): (c * failover.SPACING_M, r * failover.SPACING_M)
        for r in range(failover.ROWS)
        for c in range(failover.COLS)
    }
    assert {n["name"]: (n["x"], n["y"]) for n in doc["nodes"]} == grid

    radio = doc["radio"]
    assert radio["tx_power_dbm"] == failover.TX_POWER_DBM
    assert radio["max_range_m"] == failover.MAX_RANGE_M
    assert radio["delivery_steepness"] == failover.DELIVERY_STEEPNESS
    assert radio["bitrate_bps"] >= 10e6, "a slower medium swamps the grid in collisions"
    assert doc["router"] == {
        "trickle_ms": list(failover.DEFAULT_TRICKLE),
        "keepalive_ms": None,
    }

    assert doc["streams"] == [
        {
            "src": failover.TEAM,
            "dst": failover.HQ,
            "rate_hz": failover.RATE_HZ,
            "start_s": failover.STREAM_START_S,
        }
    ]
    assert doc["duration_s"] == failover.DURATION_S
    kills = [e for e in doc["events"] if "kill" in e]
    revives = [e for e in doc["events"] if "revive" in e]
    assert [e["at_s"] for e in kills] == [failover.FAIL_AT_S]
    assert [e["at_s"] for e in revives] == [failover.RECOVER_AT_S]
    assert kills[0]["kill"] == revives[0]["revive"]


def test_jam_the_gateway_is_the_same_field_with_a_jammer_instead_of_a_kill() -> None:
    kill = preset("kill-a-relay")
    jam = preset("jam-the-gateway")
    for key in ("radio", "router", "nodes", "streams", "duration_s"):
        assert jam[key] == kill[key], key
    assert jam["events"] == []
    assert len(jam["jammers"]) == 1
    assert jam["jammers"][0]["on_s"] == failover.FAIL_AT_S
    assert jam["jammers"][0]["off_s"] == failover.RECOVER_AT_S
