"""Pins what `sim/scenarios/reroute_sweep.py` claims: roadmap 1.5's
time-to-reroute sweep, over fields drawn from a seed rather than one grid.

The expensive part (a sweep over twenty fields) is the script's job. These
tests pin the parts a published number rests on: which flow is measured,
how every failure is classified, that nothing is dropped from the summary
silently, and that keep-alives heal faster on random fields too.
"""

from __future__ import annotations

import itertools
import json
import math
import random
import statistics
import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from reroute_sweep import (
    FAIL_AT_S,
    HEADLINE_KEEPALIVE_MS,
    HEALTHY_DELIVERY,
    KEEPALIVE_MS,
    LOSS_CAUSES,
    MEASURED,
    OUTCOMES,
    RANGES,
    RESTORE_WINDOW_S,
    Failure,
    attainable_delivery,
    best_route_delivery,
    classify,
    frame_delivery,
    loss_causes,
    pair,
    pick_flow,
    print_summary,
    route_delivery,
    run_failure,
    run_sweep,
    showcase,
    summarise,
)
from wayfinder_sim.randomise import CONNECTED_DELIVERY, draw_field
from wayfinder_sim.scenario import FIXED_MACS
from wayfinder_sim.showcase import showcase_dict
from wayfinder_sim.traffic import Flow, Hop

PICK_SEEDS = range(6)


def test_the_measured_flow_cannot_go_direct_and_survives_its_relay():
    picks = [
        (draw_field(s, RANGES), pick_flow(draw_field(s, RANGES))) for s in PICK_SEEDS
    ]
    found = [(d, p) for d, p in picks if p is not None]
    assert len(found) >= 4, "the sweep's fields should offer a multi-hop flow"
    for d, p in found:
        assert d.delivery_at(p.src, p.dst, FAIL_AT_S) < CONNECTED_DELIVERY
        assert len(p.path) >= 3
        assert p.path[0] == p.src and p.path[-1] == p.dst
        assert d.reaches(p.src, p.dst, FAIL_AT_S, without={p.path[1]})


def test_one_field_picks_one_flow():
    assert pick_flow(draw_field(1, RANGES)) == pick_flow(draw_field(1, RANGES))


@pytest.mark.parametrize(
    "path, alternative, before, restored, expected",
    [
        (None, True, 0.0, None, "no_route"),
        (("a", "b"), True, 1.0, None, "direct"),
        (("a", "r", "b"), False, 1.0, 3.0, "no_alternative"),
        (("a", "r", "b"), True, 0.5, 3.0, "unhealthy"),
        (("a", "r", "b"), True, 1.0, 3.0, "rerouted"),
        (("a", "r", "b"), True, 1.0, None, "not_restored"),
    ],
)
def test_every_failure_lands_in_exactly_one_outcome(
    path, alternative, before, restored, expected
):
    assert classify(path, alternative, before, restored) == expected
    assert expected in OUTCOMES


def test_a_failure_kills_the_relay_its_own_flow_crossed():
    d = draw_field(4, RANGES)
    f = run_failure(d, pick_flow(d), keepalive_ms=None)
    assert f.outcome in MEASURED
    assert f.path_before is not None
    assert f.victim == f.path_before[1]
    assert f.victim not in (f.src, f.dst)
    assert f.overhead_fps > 0.0


def test_a_failure_is_deterministic_for_its_seed():
    d = draw_field(3, RANGES)
    p = pick_flow(d)
    assert run_failure(d, p, keepalive_ms=None) == run_failure(d, p, keepalive_ms=None)


def test_a_failure_runs_on_the_schedule_its_mac_seed_draws():
    d = draw_field(3, RANGES)
    p = pick_flow(d)
    fixed = run_failure(d, p, keepalive_ms=None, mac_seed=FIXED_MACS)
    drawn = [run_failure(d, p, keepalive_ms=None, mac_seed=m) for m in (3, 1003)]
    # Same field, flow and channel seed: only the OGM schedule differs.
    assert any(f != fixed for f in drawn)


@pytest.mark.parametrize("mac_offset", [0, 1000])
def test_the_sweep_draws_each_seeds_ogm_schedule_from_that_seed(mac_offset):
    # wf-zywu: the probe that picks the flow and every setting's run share it.
    failures, _ = run_sweep(seeds=(3, 4), settings=(None,), mac_offset=mac_offset)
    expected = []
    for seed in (3, 4):
        d = draw_field(seed, RANGES)
        p = pick_flow(d, mac_seed=seed + mac_offset)
        expected.append(
            run_failure(d, p, keepalive_ms=None, mac_seed=seed + mac_offset)
        )
    assert failures == expected


def _synthetic(
    seed: int,
    ka: int | None,
    outcome: str,
    restored: float | None,
    held: float | None = None,
    lost: dict[str, int] | None = None,
    lost_after: dict[str, int] | None = None,
    attainable: float | None = 1.0,
    used: float | None = 1.0,
):
    if held is None and outcome == "rerouted":
        held = 1.0
    return Failure(
        seed=seed,
        keepalive_ms=ka,
        src="a",
        dst="b",
        path_before=("a", "r", "b"),
        victim="r",
        outcome=outcome,
        delivered_before=1.0,
        restored_s=restored,
        delivered_after=0.9,
        held_after=held,
        overhead_fps=2.0 if ka is None else 6.0,
        lost_before=lost or dict.fromkeys(LOSS_CAUSES, 0),
        lost_after=lost_after or dict.fromkeys(LOSS_CAUSES, 0),
        attainable=attainable,
        used=used,
    )


def test_the_summary_counts_every_outcome_and_censors_the_unrestored():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(1, None, "rerouted", 10.0),
        _synthetic(2, None, "not_restored", None),
        _synthetic(3, None, "direct", None),
        _synthetic(0, 250, "rerouted", 1.0),
    ]
    by_setting = {s.keepalive_ms: s for s in summarise(failures)}
    plain = by_setting[None]
    assert plain.counts["rerouted"] == 2
    assert plain.counts["not_restored"] == 1
    assert plain.counts["direct"] == 1
    assert sum(plain.counts.values()) == 4
    assert plain.measured == 3
    # A failure that never steadied took longer than the window: it sits at
    # the top of the order, not outside it.
    assert plain.median_s == 10.0
    assert plain.worst_s == math.inf
    assert by_setting[250].median_s == 1.0
    assert by_setting[250].worst_s == 1.0


def test_a_median_most_of_whose_failures_never_healed_is_unbounded():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(1, None, "not_restored", None),
        _synthetic(2, None, "not_restored", None),
    ]
    (plain,) = summarise(failures)
    assert plain.median_s == math.inf


def test_settings_are_compared_only_on_fields_measured_under_every_one():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(0, 250, "rerouted", 1.0),
        _synthetic(1, None, "rerouted", 30.0),
        _synthetic(1, 250, "unhealthy", None),
        _synthetic(2, None, "not_restored", None),
        _synthetic(2, 250, "rerouted", 2.0),
    ]
    paired = {s.keepalive_ms: s for s in pair(summarise(failures))}
    assert {f.seed for f in paired[None].failures} == {0, 2}
    assert {f.seed for f in paired[250].failures} == {0, 2}
    assert paired[None].worst_s == math.inf
    assert paired[250].worst_s == 2.0


def test_the_showcase_states_what_was_excluded():
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(1, None, "unhealthy", None),
        _synthetic(0, 250, "rerouted", 1.0),
        _synthetic(1, 250, "not_restored", None),
    ]
    data = showcase_dict(showcase(failures, seeds=2))
    assert data["slug"] == "reroute-sweep"
    header, *rows = data["table"]
    assert "not restored" in header
    assert len(rows) == 2
    json.dumps(data, allow_nan=False)


def _with_and_without_keepalives(seed):
    draw = draw_field(seed, RANGES)
    pick = pick_flow(draw)
    if pick is None:
        return []
    return [run_failure(draw, pick, keepalive_ms=ka) for ka in (None, 250)]


def test_keepalives_heal_faster_on_the_same_fields():
    """Healing times run from under a second to most of a minute, so the
    medians need many fields, and even fifty are a noisy sample. Since design 62
    (wf-q7ne), median seconds without and with keep-alives, and the fields where
    they heal faster and slower:

    | seeds   | without | with | faster | slower |
    |---------|---------|------|--------|--------|
    | 0-49    | 3.6     | 4.0  | 11     | 12     |
    | 50-99   | 3.2     | 1.2  | 22     | 8      |
    | 100-149 | 4.0     | 2.7  | 14     | 7      |
    | 150-199 | 3.4     | 1.0  | 18     | 3      |
    | all     | 3.6     | 2.0  | 65     | 30     |

    The router before it gives 3.6 s and 2.4 s over all 200, 69 faster and 30
    slower. This guards that gain on one window that shows it; judge a router
    change on all 200, not on this test. `test_failover.py` pins the worst case
    on a grid, where the gain is plain."""
    # Sequential: a process pool's workers cannot import this module under
    # pytest's rootdir layout, and the machine running it may be small.
    # About 3.5 minutes.
    failures = [
        f for seed in range(50, 100) for f in _with_and_without_keepalives(seed)
    ]
    paired = {s.keepalive_ms: s for s in pair(summarise(failures))}
    assert len(paired[None].failures) >= 20
    assert paired[250].median_s < paired[None].median_s

    # The paired count is steadier than two medians.
    def heal_s(f):
        return f.restored_s if f.outcome == "rerouted" else math.inf

    plain = {f.seed: heal_s(f) for f in paired[None].failures}
    kept = {f.seed: heal_s(f) for f in paired[250].failures}
    assert sum(kept[s] < plain[s] for s in plain) > sum(
        kept[s] > plain[s] for s in plain
    )


def test_a_reroute_reports_how_well_delivery_held_afterwards():
    d = draw_field(4, RANGES)
    f = run_failure(d, pick_flow(d), keepalive_ms=None)
    assert f.outcome == "rerouted"
    assert f.held_after is not None and 0.0 <= f.held_after <= 1.0


@pytest.mark.parametrize("outcome", ["not_restored", "unhealthy", "direct"])
def test_only_a_reroute_has_an_after_window(outcome):
    assert _synthetic(0, None, outcome, None).held_after is None


def test_the_summary_counts_reroutes_that_held_apart_from_those_that_went_lossy():
    failures = [
        _synthetic(0, None, "rerouted", 3.0, held=0.99),
        _synthetic(1, None, "rerouted", 3.6, held=0.68),
        _synthetic(2, None, "rerouted", 5.0, held=HEALTHY_DELIVERY),
        _synthetic(3, None, "not_restored", None),
    ]
    (plain,) = summarise(failures)
    assert plain.held == 2
    assert plain.counts["rerouted"] == 3


def test_the_keepalive_headline_is_named_in_advance_not_the_winner():
    assert HEADLINE_KEEPALIVE_MS in KEEPALIVE_MS
    # 250 ms wins here; the headline must still report the named setting.
    failures = []
    for seed in range(2):
        failures += [
            _synthetic(seed, None, "rerouted", 10.0),
            _synthetic(seed, 1000, "rerouted", 6.0),
            _synthetic(seed, 500, "rerouted", 5.0),
            _synthetic(seed, 250, "rerouted", 1.0),
        ]
    data = showcase_dict(showcase(failures, seeds=2))
    ka = data["headlines"][1]
    assert ka["value"] == "6.0 s"
    assert f"{HEADLINE_KEEPALIVE_MS} ms" in ka["detail"]
    assert "unresolved" in data["summary"]
    assert "not capped" in data["summary"]


def test_the_showcase_and_summary_survive_no_field_measured_under_every_setting(
    capsys,
):
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(0, 1000, "unhealthy", None),
        _synthetic(1, None, "no_route", None),
        _synthetic(1, 1000, "rerouted", 2.0),
    ]
    print_summary(failures, [])
    data = showcase_dict(showcase(failures, seeds=2))
    json.dumps(data, allow_nan=False)
    assert data["params"]["paired_fields"] == 0


def test_the_summary_survives_every_seed_being_skipped(capsys):
    assert pair([]) == []
    print_summary([], [0, 1, 2])
    assert "no field" in capsys.readouterr().out


# --- why flows lose packets before anything fails (#223) --------------------


class _Map:
    """A field's noiseless link map, as `loss_causes` reads it."""

    def __init__(self, links: dict[tuple[str, str], float]):
        self.links = links
        self.names = sorted({n for link in links for n in link})

    def delivery_at(self, a: str, b: str, t_s: float) -> float:
        return self.links.get((a, b), 0.0)


def test_each_lost_packet_is_charged_to_one_cause():
    flow = Flow(src="a", dest="c", flow_id=0)
    for seq in range(6):
        flow.record_sent(seq, float(seq))
    # 0: delivered over the strong path.
    flow.record_hop(0, Hop(0.0, "a", "b"))
    flow.record_heard(0, "b")
    flow.record_hop(0, Hop(0.0, "b", "c"))
    flow.record_received(0, 0.1)
    # 1: lost on the strong path's last hop: fading.
    flow.record_hop(1, Hop(1.0, "a", "b"))
    flow.record_heard(1, "b")
    flow.record_hop(1, Hop(1.0, "b", "c"))
    # 2: lost on a marginal shortcut the route switched to.
    flow.record_hop(2, Hop(2.0, "a", "c"))
    # 3: a loop between a and b.
    for snd, to in [("a", "b"), ("b", "a"), ("a", "b")]:
        flow.record_hop(3, Hop(3.0, snd, to))
    # 4: b heard it and had nowhere to send it.
    flow.record_hop(4, Hop(4.0, "a", "b"))
    flow.record_heard(4, "b")
    # 5: never left a.
    field = _Map({("a", "b"): 1.0, ("b", "c"): 0.98, ("a", "c"): 0.3})
    assert loss_causes(flow, field, 0.0, 5.0) == {
        "looped": 1,
        "marginal_link": 1,
        "faded_link": 1,
        "dropped_at_relay": 1,
        "not_sent": 1,
        "to_dead_relay": 0,
    }
    assert tuple(loss_causes(flow, field, 0.0, 0.5)) == LOSS_CAUSES
    assert sum(loss_causes(flow, field, 0.0, 0.5).values()) == 0


def test_a_failure_records_why_its_flow_lost_packets_before_the_failure():
    # Seed 1's flow used to lose 46 of its 50 packets to a routing loop (#223).
    # This does not bound the loop: how long one lasts here depends on the OGM
    # schedule more than on the router, so no limit on one run tells a good
    # router from a bad one. `STILL_LOOP_CEILING` in `test_mobility_sweep.py`
    # guards loops.
    d = draw_field(1, RANGES)
    f = run_failure(d, pick_flow(d), keepalive_ms=None)
    assert set(f.lost_before) == set(LOSS_CAUSES)


def test_the_summary_and_showcase_name_the_causes_of_pre_failure_loss(capsys):
    lost = {**dict.fromkeys(LOSS_CAUSES, 0), "marginal_link": 6, "looped": 2}
    failures = [
        _synthetic(0, None, "rerouted", 4.0),
        _synthetic(1, None, "unhealthy", None, lost=lost),
        _synthetic(0, 250, "rerouted", 1.0),
        _synthetic(1, 250, "unhealthy", None, lost=lost),
    ]
    (plain, _) = summarise(failures)
    assert plain.lost_before["marginal_link"] == 6
    print_summary(failures, [])
    assert "marginal_link" in capsys.readouterr().out
    data = showcase_dict(showcase(failures, seeds=2))
    assert "not yet known" not in data["summary"]
    assert "not yet known" not in data["headlines"][2]["detail"]
    assert "75%" in data["headlines"][2]["detail"]


# --- why reroutes do not hold (#223 part 2) ---------------------------------


def test_a_frame_lost_to_the_dead_relay_is_charged_to_it():
    flow = Flow(src="a", dest="c", flow_id=0)
    for seq in range(2):
        flow.record_sent(seq, float(seq))
    # 0: sent to the relay that has died.
    flow.record_hop(0, Hop(0.0, "a", "b"))
    # 1: lost on the strong detour: fading.
    flow.record_hop(1, Hop(1.0, "a", "d"))
    field = _Map({("a", "b"): 1.0, ("a", "d"): 1.0, ("d", "c"): 1.0})
    lost = loss_causes(flow, field, 0.0, 2.0, dead={"b"})
    assert lost["to_dead_relay"] == 1
    assert lost["faded_link"] == 1
    # With no radio dead, the same frame is fading on a strong link.
    assert loss_causes(flow, field, 0.0, 2.0)["to_dead_relay"] == 0


def test_the_best_route_is_the_one_that_delivers_most_not_the_widest():
    links = {
        ("a", "r"): 1.0,
        ("r", "c"): 1.0,
        # One marginal link delivers more than three that are each better.
        ("a", "x"): 0.8,
        ("x", "c"): 1.0,
        ("a", "y"): 0.9,
        ("y", "z"): 0.9,
        ("z", "c"): 0.9,
    }

    def best(*names: str) -> float:
        return best_route_delivery(names, lambda a, b: links.get((a, b), 0.0), "a", "c")

    assert best("a", "c", "r", "x", "y", "z") == pytest.approx(1.0)
    assert best("a", "c", "x", "y", "z") == pytest.approx(0.8)
    assert best("a", "c", "y", "z") == pytest.approx(0.729)
    assert best("a", "c") == 0.0


def test_a_links_frame_delivery_is_what_its_channel_delivers():
    # Seed 13 draws 3.6 dB of per-frame noise, so its noiseless figures are
    # well above what gets through.
    d = draw_field(13, RANGES)
    assert d.radio.noise_sigma_db > 3.0
    pos = {n: m.position(FAIL_AT_S) for n, m in zip(d.names, d.mobilities)}
    a, b = max(
        itertools.combinations(d.names, 2),
        key=lambda ab: (
            d.delivery_at(*ab, FAIL_AT_S)
            if d.delivery_at(*ab, FAIL_AT_S) < 0.99
            else 0.0
        ),
    )
    rng = random.Random(1)
    drawn = statistics.fmean(
        d.radio.evaluate(pos[a], pos[b], FAIL_AT_S, rng).delivery_probability
        for _ in range(20_000)
    )
    assert frame_delivery(d, a, b, FAIL_AT_S) == pytest.approx(drawn, abs=0.01)
    assert frame_delivery(d, a, b, FAIL_AT_S) < d.delivery_at(a, b, FAIL_AT_S) - 0.05


def test_a_route_is_priced_by_every_hop_and_a_broken_one_delivers_nothing():
    d = draw_field(13, RANGES)
    a, b, c = d.names[:3]
    hops = [frame_delivery(d, x, y, FAIL_AT_S) for x, y in ((a, b), (b, c))]
    priced = route_delivery(d, (a, b, c), FAIL_AT_S, dead="n99")
    assert priced == pytest.approx(math.prod(hops))
    # A dead relay forwards nothing, however near it is.
    assert route_delivery(d, (a, b, c), FAIL_AT_S, dead=b) == 0.0
    # `Simulation.route_path` gives None for a loop or a missing next hop.
    assert route_delivery(d, None, FAIL_AT_S, dead=b) == 0.0


def test_a_field_with_only_strong_links_can_still_be_unable_to_deliver_90():
    # Seed 39: every link of the best detour is at 0.95 or better without noise,
    # which the sweep used to read as "the route was to blame". With the noise
    # no route delivers 90%.
    d = draw_field(39, RANGES)
    p = pick_flow(d, mac_seed=39 + 5000)
    f = run_failure(d, p, keepalive_ms=None, mac_seed=39 + 5000)
    assert f.outcome == "rerouted" and f.held_after < HEALTHY_DELIVERY
    assert d.reaches(p.src, p.dst, FAIL_AT_S, without={f.victim})
    assert f.attainable < HEALTHY_DELIVERY
    start_s = FAIL_AT_S + f.restored_s + RESTORE_WINDOW_S
    assert f.attainable == attainable_delivery(
        d, p.src, p.dst, start_s, without={f.victim}
    )
    # The routes it used, priced the same way, account for what was counted.
    assert f.used == pytest.approx(f.held_after, abs=0.06)
    assert f.used <= f.attainable + 0.01


def test_a_reroute_records_why_its_flow_lost_packets_afterwards():
    # Seed 23's flow, with adverts alone, reroutes and then loses packets on
    # marginal links. It never goes back to its
    # dead relay, which a frozen TQ used to make such flows do (#166).
    d = draw_field(23, RANGES)
    f = run_failure(d, pick_flow(d), keepalive_ms=None)
    assert f.outcome == "rerouted"
    assert set(f.lost_after) == set(LOSS_CAUSES)
    # Pins #227 on this field: if a routing fix empties it, pick another field.
    # Design 43 emptied seed 6's.
    assert f.lost_after["marginal_link"] > 0
    assert f.lost_after["to_dead_relay"] == 0
    assert f.attainable is not None and f.held_after < f.attainable <= 1.0


def test_only_a_reroute_charges_loss_after_it():
    d = draw_field(1, RANGES)
    f = run_failure(d, pick_flow(d), keepalive_ms=None)
    assert f.outcome != "rerouted"
    assert sum(f.lost_after.values()) == 0
    assert f.attainable is None
    assert f.used is None


def test_the_summary_and_showcase_say_why_reroutes_did_not_hold(capsys):
    after = {**dict.fromkeys(LOSS_CAUSES, 0), "to_dead_relay": 3, "marginal_link": 1}
    failures = [
        _synthetic(
            0,
            None,
            "rerouted",
            4.0,
            held=0.6,
            lost_after=after,
            attainable=0.7,
            used=0.625,
        ),
        _synthetic(1, None, "rerouted", 4.0, held=0.95, attainable=0.99, used=0.945),
        _synthetic(
            0, 1000, "rerouted", 1.0, held=0.6, lost_after=after, attainable=0.99
        ),
        _synthetic(1, 1000, "rerouted", 1.0, held=0.95, attainable=0.99),
    ]
    plain, ka = summarise(failures)
    assert plain.lost_after["to_dead_relay"] == 3
    # A reroute that did not hold, on a field where no route delivers 90%.
    assert plain.unheld_beyond_the_field == 1
    assert ka.unheld_beyond_the_field == 0
    print_summary(failures, [])
    out = capsys.readouterr().out
    assert "to_dead_relay" in out
    # Packets counted beside the routes used, for those that did not hold and
    # those that did.
    [checked] = [
        line.split()[-4:]
        for line in out.split("priced the same way")[1].splitlines()
        if "adverts only" in line
    ]
    assert checked == ["60.0%", "62.5%", "95.0%", "94.5%"]
    data = showcase_dict(showcase(failures, seeds=2))
    assert "still open" not in data["method"]
    assert "75% to the dead relay" in data["method"]
    assert "On 1 of the 1 that did not hold, no route" in data["method"]


def test_only_reroutes_that_did_not_hold_are_charged_with_loss_after():
    after = {**dict.fromkeys(LOSS_CAUSES, 0), "marginal_link": 2}
    faded = {**dict.fromkeys(LOSS_CAUSES, 0), "faded_link": 5}
    failures = [
        _synthetic(0, None, "rerouted", 4.0, held=0.6, lost_after=after),
        # Held: its few losses afterwards are not why a reroute fails to hold.
        _synthetic(1, None, "rerouted", 4.0, held=0.95, lost_after=faded),
    ]
    (plain,) = summarise(failures)
    assert plain.lost_after["marginal_link"] == 2
    assert plain.lost_after["faded_link"] == 0
