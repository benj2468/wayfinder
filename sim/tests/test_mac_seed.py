"""wf-k9ff: a router's Trickle jitter is seeded from its MAC
(`batman::engine::jitter_seed`), and the automatic MACs are the same in every
run, so a run's `seed` never reaches the OGM schedule. `mac_seed` numbers the
automatic MACs under a prefix drawn from it, so a sweep can sample a schedule
per seed."""

from __future__ import annotations

import pytest
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.sandbox import parse
from wayfinder_sim.scenario import FIXED_MACS, Simulation
from wayfinder_sim.topology import pair


def _pair(**kwargs) -> Simulation:
    nodes = [Node("a"), Node("b")]
    return Simulation(nodes, [pair("a", "b", PerfectWire())], **{"seed": 1, **kwargs})


def _ogm_times(sim: Simulation) -> list[float]:
    tap = sim.wiretap("a-b")
    sim.run(until_s=20.0)
    return [f.t_s for f in tap.by_source(sim.mac("a"))]


def _bytes(sim: Simulation, node: str) -> bytes:
    return bytes(sim.mac(node).bytes)


def test_without_a_mac_seed_a_run_draws_its_seeds_schedule():
    drawn = {seed: _pair(seed=seed) for seed in (1, 2)}
    for seed, sim in drawn.items():
        assert _bytes(sim, "a") == _bytes(_pair(seed=9, mac_seed=seed), "a")
    assert _ogm_times(drawn[1]) != _ogm_times(drawn[2])


def test_any_integer_seed_draws_a_schedule():
    # `Simulation` takes seeds a `mac_seed` may not be; they wrap into range.
    assert _bytes(_pair(seed=-1), "a") == _bytes(_pair(mac_seed=2**64 - 1), "a")


def test_fixed_macs_are_numbered_from_one():
    sim = _pair(mac_seed=FIXED_MACS)
    assert _bytes(sim, "a") == bytes((2, 0, 0, 0, 0, 1))
    assert _bytes(sim, "b") == bytes((2, 0, 0, 0, 0, 2))


def test_a_mac_seed_puts_every_node_under_one_prefix_drawn_from_it():
    sim = _pair(mac_seed=7)
    # The reference prefix is pinned here and in the sandbox's
    # `a_mac_seed_draws_the_simulators_prefix`, so both engines give a node
    # the same MAC, and so the same OGM schedule, for the same mac_seed.
    assert _bytes(sim, "a") == bytes((2, 161, 168, 245, 241, 1))
    assert _bytes(sim, "b") == bytes((2, 161, 168, 245, 241, 2))


def test_mac_seed_zero_is_a_seed_like_any_other():
    sim = _pair(mac_seed=0)
    assert _bytes(sim, "a") == bytes((2, 208, 188, 35, 37, 1))


def test_a_mac_seed_must_fit_the_sandboxs_u64():
    with pytest.raises(ValueError, match="mac_seed"):
        _pair(mac_seed=-1)
    with pytest.raises(ValueError, match="mac_seed"):
        _pair(mac_seed=2**64)


def test_an_explicit_mac_is_kept_under_a_mac_seed():
    from wayfinder_py import PyMac

    mac = PyMac(bytes((2, 9, 9, 9, 9, 9)))
    sim = Simulation(
        [Node("a", mac=mac), Node("b")],
        [pair("a", "b", PerfectWire())],
        seed=1,
        mac_seed=7,
    )
    assert sim.mac("a") == mac


def test_the_mac_seed_moves_the_ogm_schedule_and_repeats_it():
    fixed = _ogm_times(_pair(mac_seed=FIXED_MACS))
    assert fixed == _ogm_times(_pair(mac_seed=FIXED_MACS)), "fixed MACs repeat"
    one = _ogm_times(_pair(mac_seed=1))
    assert one == _ogm_times(_pair(mac_seed=1)), "a mac_seed is deterministic"
    two = _ogm_times(_pair(mac_seed=2))
    assert one != fixed and one != two, "the mac_seed never reached the jitter"


def _sandbox_doc(**extra) -> dict:
    return {
        "schema": 1,
        "seed": 3,
        "duration_s": 5.0,
        "radio": {
            "tx_power_dbm": 14.0,
            "max_range_m": 2000.0,
            "freq_hz": 868e6,
            "bitrate_bps": 50000.0,
            "capture_db": 6.0,
        },
        "router": {"trickle_ms": [500, 4000]},
        "nodes": [
            {"name": "a", "x": 0.0, "y": 0.0},
            {"name": "b", "x": 100.0, "y": 0.0},
        ],
        **extra,
    }


def test_the_sandbox_loader_passes_a_mac_seed_through():
    run = parse(_sandbox_doc(mac_seed=7))
    assert bytes(run.simulation.mac("a").bytes) == bytes((2, 161, 168, 245, 241, 1))


def test_the_sandbox_loader_numbers_from_one_without_one():
    run = parse(_sandbox_doc())
    assert bytes(run.simulation.mac("a").bytes) == bytes((2, 0, 0, 0, 0, 1))
