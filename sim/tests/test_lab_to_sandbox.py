"""Lab → sandbox (design 42 §3.3, phase 5): a lab scenario whose topology fits
the sandbox's format publishes that scenario with its results, and the lab's
section links to it.

The failover scenario is the first. What it publishes must be the experiment
the lab measured (its grid, radio, schedule, stream, and the relay it killed),
and it must be a file the sandbox accepts, so the link never opens a refusal.
`wayfinder_sim.sandbox` mirrors the engine's `Scenario::validate`, so a file
it parses is one the page can load.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.sandbox import parse
from wayfinder_sim.showcase import Headline, Showcase, showcase_dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))
import failover

DATA = Path(__file__).resolve().parents[2] / "www" / "sim" / "data"


def test_the_failover_sandbox_scenario_is_the_lab_experiment() -> None:
    doc = failover.sandbox_scenario(victim="n11", seed=3)

    assert doc["schema"] == 1
    assert doc["seed"] == 3
    assert doc["duration_s"] == failover.DURATION_S
    grid = {
        failover.node_name(r, c): (c * failover.SPACING_M, r * failover.SPACING_M)
        for r in range(failover.ROWS)
        for c in range(failover.COLS)
    }
    assert {n["name"]: (n["x"], n["y"]) for n in doc["nodes"]} == grid

    radio = doc["radio"]
    lab = failover.build_radio()
    assert radio["tx_power_dbm"] == lab.tx_power_dbm
    assert radio["max_range_m"] == lab.max_range_m
    assert radio["freq_hz"] == lab.freq_hz
    assert radio["noise_sigma_db"] == lab.noise_sigma_db
    assert radio["delivery_steepness"] == lab.delivery_steepness
    # The lab's link has no airtime; the sandbox always has a medium, so it
    # gets one fast enough not to swamp the grid in collisions (as the
    # kill-a-relay preset does, test_sandbox_presets.py).
    assert radio["bitrate_bps"] >= 10e6
    # Named, not left to the sandbox's default (design 50 §3.2).
    assert radio["tx_delay_ms"] == failover.SANDBOX_TX_DELAY_MS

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
    assert doc["jammers"] == []
    assert doc["events"] == [
        {"at_s": failover.FAIL_AT_S, "kill": "n11"},
        {"at_s": failover.RECOVER_AT_S, "revive": "n11"},
    ]


def test_the_failover_sandbox_scenario_loads_in_the_simulator() -> None:
    run = parse(failover.sandbox_scenario(victim="n12", seed=0))
    assert len(run.flows) == 1
    assert run.duration_s == failover.DURATION_S


def test_the_radio_the_lab_runs_is_the_one_it_publishes() -> None:
    sim = failover.build_simulation()
    assert isinstance(failover.build_radio(), FreeSpacePathLoss)
    assert {link.channel for link in sim._links} == {failover.build_radio()}


def _showcase(sandbox: object) -> Showcase:
    return Showcase(
        slug="x",
        title="x",
        question="x?",
        headlines=[Headline("1", "x")],
        summary="x",
        charts=[],
        sandbox=sandbox,  # type: ignore[arg-type]
    )


def test_a_showcase_carries_its_sandbox_scenario_into_the_export() -> None:
    doc = failover.sandbox_scenario(victim="n12", seed=0)
    assert showcase_dict(_showcase(doc))["sandbox"] == doc


def test_a_showcase_without_a_sandbox_scenario_exports_none() -> None:
    assert showcase_dict(_showcase(None))["sandbox"] is None


def test_a_showcase_refuses_a_scenario_the_sandbox_would_refuse() -> None:
    doc = failover.sandbox_scenario(victim="n12", seed=0)
    doc["radio"]["typo_dbm"] = 3.0
    with pytest.raises(ValueError, match="typo_dbm"):
        _showcase(doc)
    with pytest.raises(ValueError):
        _showcase({**failover.sandbox_scenario(victim="n12", seed=0), "schema": 2})


def test_the_published_failover_result_opens_its_own_run_in_the_sandbox() -> None:
    published = json.loads((DATA / "failover.json").read_text())
    killed = [n["name"] for n in published["setup"]["nodes"] if n["role"] == "target"]
    assert len(killed) == 1
    assert published["sandbox"] == failover.sandbox_scenario(victim=killed[0])
    parse(published["sandbox"])


def test_the_published_scenario_runs_on_the_sandboxs_seed_not_the_labs() -> None:
    # The sandbox draws its own random numbers, so the lab's seed carries
    # nothing across: on some seeds the sandbox's stream goes around n12 and
    # its kill is a bystander. The sandbox's seed is the one its own engine
    # tests pin the story to (libs/wayfinder-sandbox/tests/presets.rs,
    # kill_a_relay).
    assert failover.sandbox_scenario(victim="n12")["seed"] == failover.SANDBOX_SEED
    published = json.loads((DATA / "failover.json").read_text())
    assert published["sandbox"]["seed"] == failover.SANDBOX_SEED


def test_only_scenarios_that_fit_the_format_publish_one() -> None:
    # The format has no mobility, terrain, LoRa PHY or authentication: a
    # scenario that needs them must not hand the sandbox a lookalike.
    with_sandbox = sorted(
        p.stem
        for p in DATA.glob("*.json")
        if json.loads(p.read_text()).get("sandbox") is not None
    )
    assert with_sandbox == ["failover"]
