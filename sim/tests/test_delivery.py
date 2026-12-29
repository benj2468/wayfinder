"""Pins `wayfinder_sim.delivery`, design 46's ledger replayed over a trace:
an honest stream is judged received at any rate, a dropping first hop raises
the alarm within the timeout, and the bounds design 46 §3.4 states hold."""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from wayfinder_sim import delivery
from wayfinder_sim.traffic import Flow, Hop


def make_flow(
    *,
    rate_hz: float,
    end_s: float,
    latency_s: float = 0.05,
    dropped: Callable[[float], bool] = lambda t: False,
    first_hop: Callable[[int], str] = lambda seq: "r",
) -> Flow:
    """A stream `s → d` at `rate_hz` until `end_s`, each packet through
    `first_hop(seq)`, arriving `latency_s` later unless `dropped(send_time)`."""
    flow = Flow(src="s", dest="d", flow_id=0)
    n = int(end_s * rate_hz)
    for seq in range(n):
        t = seq / rate_hz
        flow.record_sent(seq, t)
        flow.record_hop(seq, Hop(t, "s", first_hop(seq)))
        if not dropped(t):
            flow.record_received(seq, t + latency_s)
    return flow


@pytest.mark.parametrize("rate_hz", [10.0, 1.0, 0.2, 1 / 20])
def test_an_honest_stream_is_judged_received_at_any_rate(rate_hz):
    # Design 46 §3.4 / principal round 1 point 7: a group timed from its first
    # frame judged an honest 1 pkt/s stream lost by construction.
    flow = make_flow(rate_hz=rate_hz, end_s=max(60.0, 40 / rate_hz))
    ledger = delivery.judge(flow)
    assert ledger.verdicts, "nothing judged"
    assert all(v.received for v in ledger.verdicts), [
        v for v in ledger.verdicts if not v.received
    ][:3]
    assert not ledger.alarms


def test_a_first_hop_that_drops_everything_raises_the_alarm_within_the_timeout():
    flow = make_flow(rate_hz=10.0, end_s=60.0, dropped=lambda t: t >= 20.0)
    ledger = delivery.judge(flow)
    raised = ledger.first_alarm("r", after_s=20.0)
    assert raised is not None
    # The timeout, plus up to one group's span (0.7 s) and the second
    # window the EWMA needs to fall from 1.0 below 0.5 (0.8 s).
    assert raised - 20.0 <= delivery.timeout_s(0.1) + 1.5


def test_three_lost_reports_in_a_row_do_not_alarm():
    # Reports cross the same lossy air as the data: a flow that delivers
    # everything must not read as failing because some of them did not arrive.
    flow = make_flow(rate_hz=5.0, end_s=60.0)
    lost = {t for t, _, _ in delivery.report_times(flow)[8:11]}
    ledger = delivery.judge(flow, report_arrives=lambda t: t not in lost)
    assert all(v.received for v in ledger.verdicts)
    assert not ledger.alarms


def test_the_first_window_folds_from_one_like_any_other():
    # Design 46 §3.4: an unjudged first hop reads 1.0, so its first window
    # counts for half.
    flow = make_flow(rate_hz=10.0, end_s=60.0, dropped=lambda t: True)
    assert [w.ratio for w in delivery.judge(flow).windows[:1]] == [0.5]


def test_only_the_dropping_first_hop_is_alarmed():
    # Alternate first hops; only frames through "bad" are dropped.
    def hop(seq: int) -> str:
        return "bad" if seq % 2 else "good"

    flow = Flow(src="s", dest="d", flow_id=0)
    for seq in range(600):
        t = seq / 10
        flow.record_sent(seq, t)
        flow.record_hop(seq, Hop(t, "s", hop(seq)))
        if hop(seq) == "good":
            flow.record_received(seq, t + 0.05)
    ledger = delivery.judge(flow)
    assert ledger.alarmed() == {"bad"}


def test_the_alarm_clears_once_the_first_hop_delivers_again():
    flow = make_flow(rate_hz=10.0, end_s=200.0, dropped=lambda t: 10.0 <= t < 30.0)
    ledger = delivery.judge(flow)
    assert [a.raised for a in ledger.alarms] == [True, False]


def test_a_seqno_leaving_the_ring_unjudged_is_lost():
    # 100 pkt/s with a 1 s report trip keeps ~116 frames in flight: past the
    # 64-entry ring, so honest frames are judged lost there (§4.4's bound,
    # rate × RTT < 48).
    fast = delivery.judge(make_flow(rate_hz=100.0, end_s=20.0), report_delay_s=1.0)
    assert any(v.by == "ring" and not v.received for v in fast.verdicts)
    within = delivery.judge(make_flow(rate_hz=20.0, end_s=20.0), report_delay_s=1.0)
    assert all(v.received for v in within.verdicts)


def test_each_seqno_is_judged_once():
    flow = make_flow(rate_hz=10.0, end_s=60.0, dropped=lambda t: int(t) % 3 == 0)
    seqs = [v.seq for v in delivery.judge(flow).verdicts]
    assert len(seqs) == len(set(seqs))


def test_the_report_period_scales_with_the_stream_and_is_bounded():
    assert delivery.report_period_s(0.1) == 2.0
    assert delivery.report_period_s(1.0) == 4.0
    assert delivery.report_period_s(20.0) == 80.0
    assert delivery.report_period_s(600.0) == 120.0
    # Below 2 s × 4 gaps a report is due every 4 frames, not every frame.
    flow = make_flow(rate_hz=1 / 20, end_s=2000.0)
    ledger = delivery.judge(flow)
    assert len(ledger.reports) <= len(flow.sent) / 3


def test_the_judgement_is_deterministic():
    flow = make_flow(rate_hz=10.0, end_s=60.0, dropped=lambda t: int(t * 7) % 5 == 0)
    assert delivery.judge(flow) == delivery.judge(flow)


@pytest.fixture(scope="module")
def attack_runs():
    pytest.importorskip("simpy")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scenarios"))
    from selective_forwarding import run_attack

    return {
        name: run_attack(name, seed=0) for name in ("honest", "selective forwarding")
    }


def test_the_captured_relay_is_flagged_in_the_simulator(attack_runs):
    from selective_forwarding import ATTACK_AT_S

    run = attack_runs["selective forwarding"]
    raised = delivery.judge(run.flow).first_alarm(run.captured, after_s=ATTACK_AT_S)
    assert raised is not None
    assert raised - ATTACK_AT_S < 10.0


def test_no_honest_first_hop_is_flagged_in_the_simulator(attack_runs):
    assert not delivery.judge(attack_runs["honest"].flow).alarms


def test_a_lost_report_is_covered_by_the_next_one():
    # A report's bitmap reaches back 64 seqnos, so one lost now and then
    # costs an honest stream nothing.
    flow = make_flow(rate_hz=5.0, end_s=60.0)
    asked: list[float] = []

    def every_third_lost(t_s: float) -> bool:
        asked.append(t_s)
        return len(asked) % 3 != 0

    ledger = delivery.judge(flow, report_arrives=every_third_lost)
    assert ledger.reports == asked
    # The last packets may have no later report to cover them.
    lost = [v for v in ledger.verdicts if not v.received and v.seq < 270]
    assert lost == []


def test_with_every_report_lost_an_honest_stream_reads_as_lost():
    flow = make_flow(rate_hz=5.0, end_s=60.0)
    ledger = delivery.judge(flow, report_arrives=lambda _: False)
    assert ledger.verdicts and not any(v.received for v in ledger.verdicts)
