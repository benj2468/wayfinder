"""`insider_locate`: a relay is blamed for the loss its links do not explain,
and an honest one sharing its flows, or a poor link, is not."""

from __future__ import annotations

import itertools
import math
from typing import Any

import numpy as np
import pytest
from wayfinder_ml.insider_locate import (
    ONSET_S,
    QUALITY_KNOTS,
    Cell,
    Episode,
    Hop,
    LinkLoss,
    Poll,
    Suspect,
    alarm_threshold,
    cells_of,
    corrected_verdicts,
    dropping,
    evaluate,
    frame_neighbour,
    raw_loss,
    suspects,
)
from wayfinder_sim.traffic import Flow
from wayfinder_sim.traffic import Hop as Hop_

GOOD, POOR = 200.0, 150.0


def _loss() -> LinkLoss:
    """Links at `GOOD` lose 1% and links at `POOR` lose 30%."""
    lost = np.where(QUALITY_KNOTS <= 160, 0.30, 0.01)
    return LinkLoss(-np.log(1 - lost))


def _cell(path: str, received: int, judged: int = 100, quality: float = GOOD) -> Cell:
    """`judged` packets along `path` ("s-r-d"), every link at `quality`."""
    nodes = path.split("-")
    route = tuple(Hop(a, b, quality) for a, b in itertools.pairwise(nodes))
    return Cell(0.0, judged, received, route)


def _poll(next_hop=None, quality=None, t_s: float = 0.0) -> Poll:
    return Poll(t_s, next_hop or {}, quality or {})


def test_the_ends_of_a_flow_are_not_relays():
    assert _cell("s-a-b-d", 1).relays == ("a", "b")
    assert _cell("s-d", 1).relays == ()


def test_a_relay_losing_more_than_its_links_explain_is_ranked_first():
    cells = [_cell("s-bad-d", 50), _cell("s-ok-d", 98), _cell("t-ok-d", 97)]
    top = suspects(cells, _loss())[0]
    assert top.node == "bad"
    assert top.score > 10
    assert top.drop_share == pytest.approx(0.5, abs=0.05)


def test_loss_that_poor_links_explain_blames_nobody():
    # Two hops at 30% deliver 49%.
    cells = [_cell("s-r-d", 49, quality=POOR), _cell("s-ok-d", 98)]
    assert all(s.score < 1 for s in suspects(cells, _loss()))


def test_an_honest_relay_sharing_the_insiders_flows_is_not_blamed():
    # Everything through `near` also crosses `bad`, which other flows cross
    # without `near`: raw loss puts them level, the model does not.
    cells = [
        _cell("s-near-bad-d", 40),
        _cell("t-bad-d", 40),
        _cell("u-bad-e", 40),
        _cell("s-near-e", 97),
    ]
    ranked = {s.node: s for s in suspects(cells, _loss())}
    assert ranked["bad"].score > 50
    assert ranked["near"].score < 1


def test_two_insiders_are_both_found():
    cells = [_cell("s-x-d", 50), _cell("s-y-d", 40), _cell("s-ok-d", 98)]
    assert {s.node for s in suspects(cells, _loss()) if s.score > 10} == {"x", "y"}


def test_a_barely_used_relay_is_not_scored():
    assert suspects([_cell("s-r-d", 0, judged=7)], _loss()) == []
    assert [s.node for s in suspects([_cell("s-r-d", 0, judged=8)], _loss())] == ["r"]


def test_no_evidence_gives_no_suspects():
    assert suspects([], _loss()) == []
    assert raw_loss([]) == []


def test_raw_loss_ranks_by_share_lost():
    ranked = raw_loss([_cell("s-a-d", 90), _cell("s-b-d", 60)])
    assert [(s.node, round(s.score, 2)) for s in ranked] == [("b", 0.4), ("a", 0.1)]


def test_the_fit_recovers_the_curve_it_was_drawn_from():
    truth = _loss()
    cells = [
        _cell("s-d", round(1000 * math.exp(-c)), 1000, q)
        for q, c in zip(QUALITY_KNOTS, truth.cost)
    ]
    fitted = LinkLoss.fit(cells)
    np.testing.assert_allclose(np.exp(-fitted.cost), np.exp(-truth.cost), atol=0.01)


def test_a_curve_needs_something_to_fit():
    with pytest.raises(ValueError, match="no cells"):
        LinkLoss.fit([])


def test_a_link_an_insider_calls_poor_keeps_its_honest_ends_reading():
    poll = _poll(quality={("honest", "liar"): 210, ("liar", "honest"): 0})
    assert poll.link_quality("liar", "honest") == 210
    assert poll.link_quality("honest", "liar") == 210
    assert poll.link_quality("honest", "stranger") == 0


def test_a_polled_route_that_loops_or_ends_early_is_no_route():
    looped = _poll({("s", "d"): "a", ("a", "d"): "s"})
    assert looped.route("s", "d") is None
    assert _poll({("s", "d"): "a"}).route("s", "d") is None
    whole = _poll({("s", "d"): "a", ("a", "d"): "d"}, {("s", "a"): 9}).route("s", "d")
    assert whole == (Hop("s", "a", 9), Hop("a", "d", 0))


def test_a_lying_insider_stays_on_the_route_beside_the_one_it_names():
    hops = {("s", "d"): "bad", ("bad", "d"): "v", ("v", "d"): "d", ("bad", "e"): "e"}
    (lied,) = frame_neighbour([_poll({**hops, ("bad", "f"): "v"})], "bad")
    assert lied.next_hop["bad", "e"] == "v"
    assert lied.next_hop["s", "d"] == "bad"
    honest = _poll({("s", "d"): "d"})
    assert frame_neighbour([honest], "bad") == [honest]


class _Flow:
    src, dest = "s", "d"


def test_verdicts_join_the_latest_poll_before_the_send():
    direct, relayed = {("s", "d"): "d"}, {("s", "d"): "r", ("r", "d"): "d"}
    polls = [_poll(direct, t_s=0.0), _poll(relayed, t_s=1.0), _poll({}, t_s=2.0)]
    verdicts = [(0.5, True), (1.0, True), (1.9, False), (2.5, True), (9.0, True)]
    cells = cells_of([(_Flow, verdicts)], polls, from_s=0.0, to_s=5.0)
    # The send at 2.5 s has no route in its poll and the one at 9 s is late.
    assert [(c.t_s, c.judged, c.received, c.relays) for c in cells] == [
        (0.0, 1, 1, ()),
        (1.0, 2, 1, ("r",)),
    ]


def _reported(received: set[int], sent: int) -> Any:
    """A flow of `sent` packets, one a second, `received` of which arrived."""
    flow = Flow(src="s", dest="d", flow_id=0)
    for seq in range(sent):
        flow.record_sent(seq, float(seq))
        flow.record_hop(seq, Hop_(float(seq), "s", "r"))
        if seq in received:
            flow.record_received(seq, seq + 0.1)
    return flow


def test_a_later_report_corrects_what_a_lost_one_left_unknown():
    flow = _reported(set(range(10)) - {3}, 12)
    report = (9.5, 9, frozenset(range(10)) - {3})
    verdicts = dict(corrected_verdicts(flow, [report], running=False))
    assert verdicts[3.0] == 0 and verdicts[4.0] == 1
    # Nothing covers what was sent after the last report to arrive.
    assert verdicts[10.0] == verdicts[11.0] == 0


def test_a_running_count_reaches_behind_the_bitmap():
    # 200 packets, the first 100 half lost, and only the last report arrives.
    got = {q for q in range(200) if q >= 100 or q % 2}
    flow = _reported(got, 200)
    report = (199.5, 199, frozenset(q for q in got if q > 199 - 64))
    bitmap_only = [r for _, r in corrected_verdicts(flow, [report], running=False)]
    counted = [r for _, r in corrected_verdicts(flow, [report], running=True)]
    assert sum(bitmap_only) == 64
    assert sum(counted) == pytest.approx(len(got))
    assert all(0 <= r <= 1 for r in counted)


def test_the_threshold_lets_through_the_share_of_false_alarms_asked_for():
    tops = [float(i) for i in range(100)]
    threshold = alarm_threshold(tops, 0.05)
    assert sum(t > threshold for t in tops) == 5
    assert alarm_threshold(tops, 0.0) == 99.0
    with pytest.raises(ValueError, match="no honest meshes"):
        alarm_threshold([], 0.05)


def test_evaluation_counts_the_insider_and_the_wrongly_blamed_apart():
    episodes = [Episode(i, "bad", "grayhole", 30, {}) for i in range(2)]
    rankings = [
        [Suspect("bad", 9, 0.5, 50), Suspect("ok", 6, 0.1, 50)],
        [Suspect("ok", 3, 0.1, 50), Suspect("bad", 2, 0.1, 50)],
    ]
    result = evaluate(episodes, rankings, threshold=5.0)
    assert (result.ranked_first, result.caught, result.wrongly_blamed) == (0.5,) * 3
    assert math.isnan(evaluate([], [], 5.0).caught)


def test_an_episode_and_its_twin_differ_only_by_what_the_insider_withheld():
    from wayfinder_ml.insider_locate import CONDITIONS, _ranges, run_episode

    ranges = _ranges("sharp")
    bad = run_episode(302, ranges=ranges, attacked=True, window_s=10.0)
    clean = run_episode(302, ranges=ranges, attacked=False, window_s=10.0)
    assert bad.insider is not None and bad.withheld > 0
    assert clean.insider is None and clean.withheld == 0
    assert set(bad.cells) == set(clean.cells) == set(CONDITIONS)

    def through(episode: Episode) -> tuple[int, int]:
        cells = [c for c in episode.cells["counts"] if bad.insider in c.relays]
        return sum(c.received for c in cells), sum(c.judged for c in cells)

    got_bad, sent_bad = through(bad)
    got_clean, sent_clean = through(clean)
    assert got_bad / sent_bad < got_clean / sent_clean - 0.2
    # Lost reports can only turn "received" into "lost".
    for e in (bad, clean):
        received = [
            sum(c.received for c in e.cells[k])
            for k in ("counts", "reports", "reports, corrected")
        ]
        assert received[1] <= received[2] <= received[0]


def test_an_on_off_insider_drops_in_alternate_periods_from_the_onset():
    assert not dropping(ONSET_S - 0.1, None)
    assert dropping(ONSET_S, None) and dropping(ONSET_S + 100.0, None)
    assert not dropping(ONSET_S - 0.1, 10.0)
    on = [ONSET_S, ONSET_S + 9.9, ONSET_S + 20.0, ONSET_S + 39.9]
    off = [ONSET_S + 10.0, ONSET_S + 19.9, ONSET_S + 30.0]
    assert all(dropping(t, 10.0) for t in on)
    assert not any(dropping(t, 10.0) for t in off)
    with pytest.raises(ValueError):
        dropping(ONSET_S, 0.0)


def test_an_on_off_insider_withholds_less_than_one_that_never_stops():
    from wayfinder_ml.insider_locate import _ranges, run_episode

    ranges = _ranges("sharp")
    steady = run_episode(302, ranges=ranges, attacked=True, window_s=20.0)
    on_off = run_episode(302, ranges=ranges, attacked=True, window_s=20.0, on_off_s=5.0)
    assert on_off.insider == steady.insider
    assert 0 < on_off.withheld < steady.withheld
