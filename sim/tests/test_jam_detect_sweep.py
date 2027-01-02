"""Pins what `sim/scenarios/jam_detect_sweep.py` claims: roadmap 2.3's first
question, whether a radio can tell from state its own router already holds
that it is being jammed, rather than that one neighbour went away.

The full sweep (forty fields, three runs each) is the script's job. These
tests pin the parts its numbers rest on: the detector's signal and its
neighbour floor, the ground-truth label read off the geometry, how samples
are scored, and on one small field that the jammed radio raises the alarm
while nothing does on a quiet run.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("simpy")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))

from jam_detect_sweep import (
    EVENT_FOR_S,
    EVENT_S,
    KINDS,
    MIN_NEIGHBOURS,
    RANGES,
    Sample,
    alarm,
    denied_share,
    detection_delays,
    power_off_false_alarms_by_records,
    run_field,
    score,
    showcase,
    silent_share,
    target_hold,
    target_of,
)
from wayfinder_sim.node import DEFAULT_TRICKLE
from wayfinder_sim.randomise import draw_field
from wayfinder_sim.scenario import FIXED_MACS
from wayfinder_sim.showcase import showcase_dict

SMALL_SEED = 2
"""Seven static radios over 864 m: the cheapest field in the sweep's range
(`test_jammer_sweep.py` uses it for the same reason)."""


def test_the_sweep_draws_static_fields():
    # A radio that drives out of earshot of everyone looks exactly like a
    # jammed one; that confounder is left out, and the docstring says so.
    assert RANGES.mobile_fraction == (0.0, 0.0)


def test_the_sweep_runs_under_arrival_timing():
    """Design 50 §4: every run puts a frame on the air when the radio would,
    at the shared segment's 10 ms default delay."""
    from jam_detect_sweep import build_simulation

    sim = build_simulation(draw_field(SMALL_SEED, RANGES), mac_seed=0)
    assert sim.timing == "arrival"
    assert {link.tx_delay_s for link in sim._links} == {0.010}


def test_silent_share_counts_neighbours_not_heard_within_the_window():
    assert silent_share((), window_s=5.0) is None
    assert silent_share((1000.0, 6000.0), window_s=5.0) == 0.5
    # Heard exactly a window ago is still heard.
    assert silent_share((5000.0,), window_s=5.0) == 0.0
    assert silent_share((5001.0, 9000.0), window_s=5.0) == 1.0


def test_denied_share_compares_each_neighbour_with_the_noise_at_the_receiver():
    assert denied_share((), interference_dbm=-70.0) is None
    assert denied_share((-60.0, -80.0), interference_dbm=None) == 0.0
    # -60 beats -70 by 10 dB, past the 6 dB capture margin; -80 does not.
    assert denied_share((-60.0, -80.0), interference_dbm=-70.0) == 0.5
    # Within the margin, even above the noise, is denied.
    assert denied_share((-65.0,), interference_dbm=-70.0) == 1.0


def test_alarm_needs_more_than_one_neighbour():
    # A radio with one neighbour cannot tell being jammed from that
    # neighbour powering off: both silence everything it hears.
    assert MIN_NEIGHBOURS == 2
    assert not alarm(1, 1.0, threshold=1.0)
    assert alarm(2, 1.0, threshold=1.0)
    assert not alarm(3, 0.5, threshold=0.75)
    assert not alarm(0, None, threshold=0.5)


def test_target_is_drawn_from_the_seed():
    draw = draw_field(SMALL_SEED, RANGES)
    assert target_of(draw) == target_of(draw_field(SMALL_SEED, RANGES))
    assert target_of(draw) in draw.names


def _s(kind, denied, ages, *, node="a", t_s=50.0, target=False):
    return Sample(kind, 0, node, t_s, tuple(ages), denied, target)


def test_score_splits_samples_by_their_label():
    early = EVENT_S + 1.0
    samples = [
        _s("jam", 1.0, (9000.0, 100.0), t_s=early),  # jammed, within the window
        _s("jam", 1.0, (9000.0, 9000.0)),  # jammed, alarmed
        _s("jam", 0.6, (100.0, 9000.0)),  # jammed, missed
        _s("jam", 1.0, (9000.0,)),  # jammed, one neighbour: undecidable
        _s("jam", 0.3, (9000.0, 9000.0)),  # partly jammed, alarmed
        _s("fail", 0.0, (9000.0, 9000.0)),  # clear, false alarm
        _s("quiet", 0.0, (100.0, 100.0)),  # clear, quiet
        _s("quiet", None, ()),  # no usable neighbour: clear
    ]
    sc = score(samples, window_s=5.0, threshold=1.0)
    assert (sc.jammed, sc.caught, sc.too_few, sc.early) == (4, 1, 1, 1)
    assert (sc.partly, sc.partly_alarmed) == (1, 1)
    assert sc.clear == 3
    assert sc.false_alarms == {"fail": 1}
    assert sc.false_alarm_rate == pytest.approx(1 / 3)
    assert sc.detection_rate == pytest.approx(1 / 4)
    # Past the first window, the only misses left are the ones the signal
    # could have caught.
    assert sc.late_detection_rate == pytest.approx(1 / 3)


def test_target_hold_is_the_share_of_the_jamming_the_alarm_stays_up():
    start = EVENT_S + 5.0
    samples = [
        _s("jam", 1.0, (9000.0, 9000.0), t_s=EVENT_S + 1.0, target=True),  # early
        _s("jam", 1.0, (9000.0, 9000.0), t_s=start, target=True),
        _s("jam", 1.0, (9000.0,), t_s=start + 5.0, target=True),  # records purged
        _s("jam", 0.0, (9000.0, 9000.0), t_s=EVENT_S + EVENT_FOR_S, target=True),
        _s("jam", 1.0, (9000.0, 9000.0), node="b", t_s=start),
    ]
    assert target_hold(samples, window_s=5.0, threshold=1.0) == 0.5


def test_detection_delay_is_the_first_alarm_on_the_target_after_the_jammer():
    samples = [
        _s("jam", 0.0, (9000.0, 9000.0), t_s=EVENT_S - 1.0, target=True),
        _s("jam", 1.0, (100.0, 100.0), t_s=EVENT_S + 1.0, target=True),
        _s("jam", 1.0, (9000.0, 9000.0), t_s=EVENT_S + 6.0, target=True),
        _s("jam", 1.0, (9000.0, 9000.0), node="b", t_s=EVENT_S + 2.0),
    ]
    assert detection_delays(samples, window_s=5.0, threshold=1.0) == [6.0]
    never = [_s("jam", 1.0, (100.0, 100.0), t_s=EVENT_S + 1.0, target=True)]
    assert detection_delays(never, window_s=5.0, threshold=1.0) == [None]


def test_power_off_false_alarms_split_by_how_many_records_the_radio_holds():
    # The rule's discrimination is only tested on a radio with few
    # neighbours: with six, one powering off cannot silence them all. So the
    # split counts the `fail` runs alone: a jam target at the switch-off
    # instant holds few records only because its router purged the rest, and
    # is a labelling boundary, not a sparse radio fooled by a power-off.
    samples = [
        _s("fail", 0.0, (9000.0, 9000.0)),  # 2 records, false alarm
        _s("fail", 0.0, (100.0, 9000.0)),  # 2 records, clear
        _s("fail", 0.0, (9000.0, 9000.0, 9000.0)),  # 3 records, false alarm
        _s("fail", 0.0, (100.0,) * 6),  # 4+ records, clear
        _s("fail", 0.0, (9000.0,)),  # 1 record: never alarms
        _s("quiet", 0.0, (9000.0, 9000.0)),  # not a power-off run
        # The jam target at the switch-off instant: clear, alarmed, not counted.
        _s("jam", 0.0, (9000.0, 9000.0), t_s=EVENT_S + EVENT_FOR_S, target=True),
        _s("jam", 1.0, (9000.0, 9000.0)),  # jammed: not a clear sample
    ]
    assert power_off_false_alarms_by_records(samples, window_s=5.0, threshold=1.0) == {
        "0-1": (0, 1),
        "2": (1, 2),
        "3": (1, 1),
        "4+": (0, 1),
    }


@pytest.fixture(scope="module")
def small_runs():
    draw = draw_field(SMALL_SEED, RANGES)
    return draw, {k: run_field(draw, k, mac_seed=FIXED_MACS) for k in KINDS}


def test_only_the_jam_run_has_jammed_samples(small_runs):
    draw, runs = small_runs
    for kind in ("quiet", "fail"):
        assert all(s.denied in (None, 0.0) for s in runs[kind])
    target = target_of(draw)
    jam = [s for s in runs["jam"] if s.node == target]
    assert all(s.target for s in jam)
    assert all(s.denied == 0.0 for s in jam if s.t_s < EVENT_S)
    during = [s for s in jam if EVENT_S <= s.t_s < EVENT_S + EVENT_FOR_S]
    assert during and all(s.denied == 1.0 for s in during)


def test_a_powered_off_radio_is_not_sampled(small_runs):
    draw, runs = small_runs
    target = target_of(draw)
    assert not [s for s in runs["fail"] if s.node == target and s.t_s >= EVENT_S]
    assert [s for s in runs["fail"] if s.node == target and s.t_s < EVENT_S]


def test_the_jammed_radio_alarms_and_a_quiet_field_does_not(small_runs):
    _, runs = small_runs
    assert score(runs["quiet"], window_s=5.0, threshold=1.0).false_alarms == {}
    (delay,) = detection_delays(runs["jam"], window_s=5.0, threshold=1.0)
    # A window of silence can start at the last OGM heard before the jammer,
    # up to one Trickle i_max (2 s) earlier, so the alarm can come that much
    # before a window has passed (on arrival timing, 4.5 s on this field).
    assert delay is not None and 5.0 - DEFAULT_TRICKLE[1] / 1000 <= delay <= 8.0


def test_showcase_reports_every_window_and_threshold(small_runs):
    _, runs = small_runs
    samples = [s for kind in KINDS for s in runs[kind]]
    data = showcase_dict(showcase(samples, seeds=1))
    assert data["slug"] == "jam-detect-sweep"
    header, *rows = data["table"]
    assert header[:2] == ["window (s)", "threshold"]
    assert len(rows) == 9
    assert "records" in data["method"]
