"""Pins both sides of the default profile's table edge in
`sim/scenarios/scale.py`: a mesh well inside it converges within seconds and
delivers both ways, and a mesh just past it degrades instead of collapsing
into an advert storm (#104)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from scale import run_size


def test_a_mesh_inside_the_table_converges_fast_and_delivers_both_ways():
    run = run_size(49)
    assert run.converged_s is not None and run.converged_s < 10.0
    assert run.to_hq > 0.98
    assert run.from_hq > 0.98
    assert run.hq_table == 48


def test_a_mesh_just_past_the_table_edge_does_not_storm():
    """Past the 128-entry table, routers evict and re-learn originators every
    round. Before #104 each re-learn reset Trickle and re-flooded, so control
    traffic jumped ~6x and delivery collapsed (163 frames/s/node and 80%/83% at
    132 nodes). The cost per node must stay near the healthy mesh's.

    Every relay sends toward HQ, so none may evict it to admit a node nobody
    sends to: that cost 4 to 10% of this traffic, depending on the OGM schedule
    (wf-4s5x). HQ cannot hold 3 of the 131 nodes it sends to, which bounds the
    other direction."""
    inside = run_size(121)
    past = run_size(132)
    assert past.frames_per_node_s < 1.5 * inside.frames_per_node_s
    assert past.to_hq > 0.98
    assert past.from_hq > 0.95


def _runs(past_frames: float) -> list:
    """Runs shaped like the 2026-12-03 export (seed 0): healthy up to 128
    nodes, then 132 and 144 past the table edge with `past_frames` frames/s
    per node. Synthetic, so the page's wording is tested without a sim run."""
    from scale import ScaleRun

    def run(n, to_hq, from_hq, frames):
        return ScaleRun(
            nodes=n,
            converged_s=2.0,
            to_hq=to_hq,
            from_hq=from_hq,
            hq_reaches=1.0,
            frames_per_node_s=frames,
            channel_frames_s=frames * n,
            hq_table=min(n - 1, 128),
            median_table=min(n - 1, 128),
            mean_hops=6.0,
            max_hops=13,
        )

    return [
        run(25, 1.0, 0.997, 6.7),
        run(121, 0.995, 0.996, 23.6),
        run(128, 0.995, 0.99, 25.4),
        run(132, 0.995, 0.923, past_frames),
        run(144, 0.858, 0.797, past_frames + 1.0),
    ]


def test_the_page_reports_flat_control_traffic_past_the_edge_not_a_storm():
    """#104 fixed the eviction storm, but the page's generated prose still
    described it ("doesn't degrade gracefully", "control traffic jumps 1x",
    "the storm itself is worth fixing"). The text has to say what the
    measurement shows: traffic stays flat and delivery degrades gradually."""
    from scale import showcase
    from wayfinder_sim.showcase import showcase_dict

    data = showcase_dict(showcase(_runs(past_frames=25.9)))
    text = " ".join(
        [data["summary"]]
        + [f"{h['value']} {h['label']} {h['detail']}" for h in data["headlines"]]
        + [c.get("caption") or "" for c in data["charts"]]
    )
    for stale in ("storm", "jump", "gracefully", "collapse", "pins every router"):
        assert stale not in text, stale
    assert "86% to HQ and 80% from it at 144 nodes" in text
    assert "25 → 26 frames/s per node" in text


def test_the_page_refuses_to_call_a_storm_flat():
    """The flat-traffic wording is a claim about the measurement, so a run
    where control traffic does jump past the edge must not be published
    under it."""
    from scale import showcase

    with pytest.raises(RuntimeError, match="control traffic"):
        showcase(_runs(past_frames=163.0))


def test_the_page_quotes_the_range_over_the_schedules_not_one_run():
    """Delivery past the edge depends on the OGM schedule, so the page gives
    the median run and the range, one point per size."""
    from dataclasses import replace

    from scale import showcase
    from wayfinder_sim.showcase import showcase_dict

    runs = _runs(past_frames=25.9)
    runs += [replace(r, from_hq=r.from_hq - 0.02, converged_s=3.0) for r in runs[-3:]]
    runs += [replace(r, from_hq=r.from_hq + 0.02) for r in runs[2:5]]
    data = showcase_dict(showcase(runs))
    edge, past, _ = data["headlines"]
    assert "within 3 s" in edge["detail"]
    assert past["value"] == "80%"
    assert "78%–82%" in past["detail"]
    assert data["charts"][0]["series"][0]["x"] == [25, 121, 128, 132, 144]


def test_one_bad_schedule_inside_the_table_stops_the_page():
    """The healthy side's claim is for every run, not the median one."""
    from dataclasses import replace

    from scale import showcase

    runs = _runs(past_frames=25.9)
    bad = replace(runs[1], to_hq=0.5)
    with pytest.raises(RuntimeError, match="121 nodes"):
        showcase([*runs, runs[1], bad])
