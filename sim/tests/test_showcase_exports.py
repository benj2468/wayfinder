"""The terrain and satellite scenarios' results-page exports: the claims the
page makes from them hold on a cut-down run."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

import mountain_relay
import satellite_relay
from wayfinder_sim.mobility import Vec3
from wayfinder_sim.recorder import Recorder
from wayfinder_sim.showcase import showcase_dict, spread
from wayfinder_sim.sweep import SweepResult


def test_mountain_export_profiles_a_ridge_blocking_the_worst_outage():
    results = mountain_relay.run_placement_sweep(["summits", "valley floor"])
    data = showcase_dict(
        mountain_relay.showcase(results, mountain_relay.build_terrain())
    )
    assert data["slug"] == "mountain-relay"
    profile = data["charts"][-1]
    ground, los, _ = (s["y"] for s in profile["series"])
    # The page says the ridge blocks the line of sight: it must.
    assert any(g > l for g, l in zip(ground, los))


def test_satellite_export_one_plane_beats_a_split_constellation():
    results = satellite_relay.run_constellation_sweep([(1, 6), (2, 3)])
    data = showcase_dict(satellite_relay.showcase(results))
    assert data["slug"] == "satellite-relay"
    route = {row[0]: row[3] for row in data["table"][1:]}
    assert route["1x6 (6 satellites)"] > route["2x3 (6 satellites)"]


def test_spread_is_one_figure_when_every_run_rounds_to_it():
    assert spread([0.334, 0.353, 0.341]) == "33%–35%"
    assert spread([0.341, 0.338]) == "34%"
    assert spread([44.5, 25.8], ".0f") == "26–44"


def _flight(up: int, crossing: int = 0) -> Recorder:
    """A satellite flight of 100 samples: a route for the first `up`, across
    the ring for the first `crossing` of those."""
    rec = Recorder(interval_ms=60_000)
    for i in range(100):
        path = ("gcsa", "sat00", "low") if i < up else ()
        if i < crossing:
            path = ("gcsa", "sat00", "sat01", "low")
        rec.append(
            i * 60.0,
            {
                "route": "gcsa-sat00" if path else None,
                "path": path,
                "positions": {
                    "gcsa": Vec3(0, 0, 0),
                    "low": Vec3(i * 1000.0, 0, 0),
                },
                "visible": ("sat00",),
            },
        )
    return rec


def test_satellite_headlines_are_the_median_flight_with_the_range():
    """One flight's longest gap read 26 or 44 minutes by its OGM schedule, and
    its deepest route 3 or 7 hops, so no one flight is the answer."""
    flights = [(30, 10), (50, 25), (40, 24)]
    results = [SweepResult((1, 6), _flight(*f)) for f in flights]
    results += [SweepResult((2, 3), _flight(up)) for up in (20, 10, 21)]
    data = showcase_dict(satellite_relay.showcase(results))
    in_plane, split, ring = data["headlines"]
    assert in_plane["value"] == "40%"
    assert "30%–50%" in in_plane["detail"]
    assert "50–70 min" in in_plane["detail"]
    assert split["value"] == "20%"
    # Over all three flights, 59 of the 120 routed samples cross the ring.
    assert ring["value"] == "49%"
    # One bar per geometry, not one per flight.
    assert len(data["charts"][0]["series"][0]["x"]) == 2
    assert len(data["table"]) == 3


def _transit(up: int) -> Recorder:
    """A mountain transit of 100 samples, in touch for the first `up`."""
    rec = Recorder(interval_ms=1000)
    for i in range(100):
        rec.append(
            float(i),
            {
                "reachable": ("r1",) if i < up else (),
                "drone_pos": Vec3(300.0 + 70 * i, 2400.0, 400.0),
            },
        )
    return rec


def _mountain(summits: tuple[int, ...], mixed: tuple[int, ...]) -> dict:
    ups = {"summits": summits, "mixed": mixed, "single summit": (40, 50, 45)}
    results = [SweepResult(p, _transit(u)) for p, us in ups.items() for u in us]
    return showcase_dict(
        mountain_relay.showcase(results, mountain_relay.build_terrain())
    )


def test_mountain_headlines_are_the_median_flight_with_the_range():
    """On 4 of 15 seeds the mixed placement beat the summits, so one flight
    each can publish the wrong winner. Here the mix has the best flight and
    the summits the better median."""
    data = _mountain(summits=(77, 74, 79), mixed=(70, 85, 75))
    best, worst, _ = data["headlines"]
    assert best["value"] == "77%"
    assert "summits" in best["label"]
    assert "74%–79%" in best["detail"]
    assert worst["value"] == "45%"
    assert "40%–50%" in worst["detail"]
    assert len(data["table"]) == 4


def test_mountain_export_says_when_the_best_two_placements_are_not_separated():
    def caption(data: dict) -> str:
        return data["charts"][1]["caption"] or ""

    assert "overlap" in caption(_mountain((77, 74, 79), (70, 85, 75)))
    assert "overlap" not in caption(_mountain((77, 74, 79), (60, 65, 62)))
