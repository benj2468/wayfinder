import pytest

pytest.importorskip("simpy")

from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.mobility import Static, Vec3, Waypoints
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.sweep import arguments, median_by, run_over, run_sweep
from wayfinder_sim.topology import pair


def _build(trickle_i_min_ms: int) -> Simulation:
    nodes = [
        Node("a", trickle=(trickle_i_min_ms, 500)),
        Node("b", trickle=(trickle_i_min_ms, 500)),
    ]
    links = [pair("a", "b", PerfectWire())]
    sim = Simulation(nodes, links, seed=0)
    sim.record("route", lambda s: s.route_via("a", "b"))
    return sim


def test_run_sweep_returns_one_result_per_value_in_order():
    values = [50, 100, 200]

    results = run_sweep(_build, values, until_s=3.0, sample_interval_ms=50)

    assert [r.param for r in results] == values
    for r in results:
        assert len(r.recorder.times_s) > 0
        assert r.recorder.column("route")[-1] == "a-b"


def _build_moving(speed_m_s: float) -> Simulation:
    nodes = [
        Node("a", mobility=Static(Vec3(0, 0, 0))),
        Node(
            "b",
            mobility=Waypoints(
                (Vec3(0, 0, 0), Vec3(100, 0, 0)), speed_m_s=speed_m_s, loop="once"
            ),
        ),
    ]
    links = [pair("a", "b", PerfectWire())]
    sim = Simulation(nodes, links, seed=0)
    sim.record("distance", lambda s: s.distance("a", "b"))
    return sim


def test_run_sweep_builds_an_independent_simulation_per_value():
    # A shared/reused Simulation across values (rather than a fresh `build`
    # call per value) would leak state between runs — e.g. all results
    # showing the same trajectory regardless of `speed_m_s`.
    results = run_sweep(
        _build_moving, [10.0, 50.0], until_s=2.0, sample_interval_ms=100
    )

    slow_final_distance = results[0].recorder.column("distance")[-1]
    fast_final_distance = results[1].recorder.column("distance")[-1]
    assert fast_final_distance > slow_final_distance


_odd_only = {n: [n, 10 * n] for n in (1, 3, 5)}.get
"""Results for odd items, `None` for the rest. A dict's `get`, because a worker
process cannot import a function defined in a test module."""


@pytest.mark.parametrize("jobs", [1, 3])
def test_run_over_keeps_the_order_and_names_what_was_skipped(jobs):
    runs, skipped = run_over(_odd_only, iter([5, 2, 3, 4, 1]), jobs=jobs)
    assert runs == [5, 50, 3, 30, 1, 10]
    assert skipped == [2, 4]


def test_run_over_tells_an_empty_result_from_a_skip():
    assert run_over(lambda n: [] if n else None, [0, 1]) == ([], [0])


def test_run_over_nothing_is_nothing():
    assert run_over(_odd_only, [], jobs=4) == ([], [])


def test_every_sweep_takes_the_same_arguments(tmp_path):
    parser = arguments("First line.\n\nRest.", seeds=7)
    assert parser.description == "First line."
    args = parser.parse_args([])
    assert (args.seeds, args.mac_offset, args.export) == (7, 0, None)
    assert args.jobs >= 1
    args = parser.parse_args(["--mac-offset", "1000", "--export", str(tmp_path)])
    assert (args.mac_offset, args.export) == (1000, tmp_path)
    assert not hasattr(arguments(None, seeds=1, export=False).parse_args([]), "export")


def test_median_by_returns_a_whole_run_not_an_average():
    runs = [(0.9, "a"), (0.1, "b"), (0.5, "c")]
    assert median_by(runs, key=lambda r: r[0]) == (0.5, "c")
    assert median_by(runs[:1], key=lambda r: r[0]) == (0.9, "a")


def test_a_script_that_cannot_move_the_schedule_alone_does_not_offer_to():
    parser = arguments("doc", seeds=5, mac_offset=False)
    assert parser.parse_args([]).seeds == 5
    with pytest.raises(SystemExit):
        parser.parse_args(["--mac-offset", "1"])
