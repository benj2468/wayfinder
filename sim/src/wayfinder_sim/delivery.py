"""The design-46 delivery ledger, computed offline from a `Flow`'s trace.

Design 46 (`docs/design/46-end-to-end-delivery-reports.md`) has the
destination of a tracked unicast stream report back which seqnos arrived, and
the source judge each seqno once, per first hop, from those reports or a
timeout. This module is that judgement replayed over what the simulator
recorded: the send time and first hop of every packet (`Flow.sent`,
`Flow.hops`) and its arrival time (`Flow.received`). It is the reference the
router's own ledger is checked against (design 46 §7.1,
`sim/tests/test_delivery_parity.py`), and the source of the numbers in §3.5.

What it models, per design 46 §3.2-§3.4:

- **Reports.** The destination sends one when `REPORT_EVERY_FRAMES` frames have
  arrived since the last, or when its report period has passed since the first
  unreported arrival. The period is `clamp(PERIOD_GAPS * gap, REPORT_MIN_MS,
  REPORT_MAX_MS)`, `gap` being an EWMA of the inter-arrival gap. A report
  covers the 64 seqnos at and below the highest one received.
- **Judging.** The source judges a seqno at the first report that covers it, or
  as lost when its group of 8 is still uncovered `timeout` after the group's
  *last* send (so a group errs late, never early), or as lost when it leaves
  the 64-entry send ring unjudged.
  `timeout = TIMEOUT_PERIODS * period + RTT_MARGIN_MS`, with
  `period` from the source's own inter-send gap.
- **Ratio.** Per first hop, every `MIN_JUDGED` verdicts fold into an EWMA
  (`ratio/2 + window/2`) that starts at 1.0, and which decays toward "unknown" (1.0) with
  `RATIO_HALF_LIFE_MS`. The alarm rises below `ALARM_BELOW` with at least
  `ALARM_MIN_JUDGED` verdicts, and clears above `ALARM_CLEAR`.

What it does not model: epochs (a flow is one source row for its whole
life, with no reboot or eviction, so no epoch change), and the
report's own path is lossless with a fixed
`report_delay_s` unless `judge` is given `report_arrives`. Report loss can only turn a "received" into a timeout's
"lost", so this is the generous case for an honest flow and changes nothing
for an attacked one, whose verdicts are already "lost". The insider is the one
the simulator has (`wayfinder_sim.insider`): it drops, or sends junk in place
of the data. Junk never arrives as a stream packet, so it is judged lost here;
the router agrees on a signed mesh and reads it as delivered on an open one.
`Simulation.replay` sends recorded data and reports again; this module sees none
of them, and assumes the ledgers refuse them as §3.3 says
(`sim/tests/test_replay.py` checks the router).

Deterministic: no randomness, so a seeded run's trace gives the same verdicts.
"""

from __future__ import annotations

import dataclasses
import heapq
from collections.abc import Callable, Sequence

from wayfinder_sim.traffic import Flow

REPORT_EVERY_FRAMES = 16
REPORT_MIN_MS = 2_000
REPORT_MAX_MS = 120_000
PERIOD_GAPS = 4
TIMEOUT_PERIODS = 4
RTT_MARGIN_MS = 1_000
GROUP = 8
RING = 64
MIN_JUDGED = 8
RATIO_HALF_LIFE_MS = 60_000
ALARM_BELOW = 0.5
ALARM_CLEAR = 0.7
ALARM_MIN_JUDGED = 16
GAP_EWMA = 0.125
"""Weight of the newest gap in the inter-send and inter-arrival EWMAs."""


def report_period_s(gap_s: float | None) -> float:
    """The report period for a stream whose frames are `gap_s` apart: four
    gaps, held between 2 s and 120 s. Unknown gap reads as the floor."""
    lo, hi = REPORT_MIN_MS / 1000, REPORT_MAX_MS / 1000
    if gap_s is None:
        return lo
    return min(hi, max(lo, PERIOD_GAPS * gap_s))


def timeout_s(gap_s: float | None) -> float:
    """How long the source waits for a report before judging a group lost."""
    return TIMEOUT_PERIODS * report_period_s(gap_s) + RTT_MARGIN_MS / 1000


def _ewma(prev: float | None, sample: float) -> float:
    return sample if prev is None else prev + GAP_EWMA * (sample - prev)


@dataclasses.dataclass(frozen=True)
class Verdict:
    """One seqno judged: `received` or lost, at `t_s`, against `first_hop`."""

    seq: int
    first_hop: str
    t_s: float
    received: bool
    by: str
    """`"report"`, `"timeout"` or `"ring"`: what judged it."""


@dataclasses.dataclass(frozen=True)
class Window:
    """`MIN_JUDGED` verdicts on one first hop folded into its ratio at `t_s`."""

    first_hop: str
    t_s: float
    window: float
    ratio: float
    judged: int


@dataclasses.dataclass(frozen=True)
class AlarmEvent:
    """The `DataNotDelivered` alarm rising (`raised`) or clearing."""

    first_hop: str
    t_s: float
    raised: bool


@dataclasses.dataclass
class Ledger:
    """Every verdict, folded window and alarm transition of one stream."""

    reports: list[float] = dataclasses.field(default_factory=list)
    """Send times of the destination's reports."""
    verdicts: list[Verdict] = dataclasses.field(default_factory=list)
    windows: list[Window] = dataclasses.field(default_factory=list)
    alarms: list[AlarmEvent] = dataclasses.field(default_factory=list)

    def first_alarm(self, first_hop: str, after_s: float = 0.0) -> float | None:
        """When the alarm first rose against `first_hop` at or after
        `after_s`, or `None`."""
        return next(
            (
                a.t_s
                for a in self.alarms
                if a.raised and a.first_hop == first_hop and a.t_s >= after_s
            ),
            None,
        )

    def alarmed(self, after_s: float = 0.0) -> set[str]:
        """Every first hop the alarm rose against at or after `after_s`."""
        return {a.first_hop for a in self.alarms if a.raised and a.t_s >= after_s}

    def low_windows(self, below: float = ALARM_BELOW) -> list[Window]:
        """Windows whose own share of received verdicts was under `below`."""
        return [w for w in self.windows if w.window < below]


def report_times(flow: Flow) -> list[tuple[float, int, frozenset[int]]]:
    """The destination's reports: `(send_time, highest, received seqnos in
    the 64 below and at highest)`, in send order."""
    arrivals = sorted((t, seq) for seq, t in flow.received.items())
    out: list[tuple[float, int, frozenset[int]]] = []
    got: set[int] = set()
    highest = -1
    since = 0
    first_unreported: float | None = None
    gap: float | None = None
    last_arrival: float | None = None

    def emit(t: float) -> None:
        nonlocal since, first_unreported
        covered = frozenset(s for s in got if highest - RING < s <= highest)
        out.append((t, highest, covered))
        since = 0
        first_unreported = None

    for t, seq in arrivals:
        # A period deadline that passed before this arrival fires first.
        if first_unreported is not None:
            due = first_unreported + report_period_s(gap)
            if due <= t:
                emit(due)
        if last_arrival is not None:
            gap = _ewma(gap, t - last_arrival)
        last_arrival = t
        got.add(seq)
        highest = max(highest, seq)
        since += 1
        if first_unreported is None:
            first_unreported = t
        if since >= REPORT_EVERY_FRAMES:
            emit(t)
    if first_unreported is not None:
        emit(first_unreported + report_period_s(gap))
    return out


def judge(
    flow: Flow,
    *,
    report_delay_s: float = 0.2,
    report_arrives: Callable[[float], bool] | None = None,
) -> Ledger:
    """Replay design 46's source and destination ledgers over `flow`.

    `report_delay_s` is the report's trip back to the source, and
    `report_arrives(send_time)` whether the report sent then gets there; by
    default every one does. It is asked once per report, in send order.
    `Ledger.reports` lists every report sent, lost ones included. Packets that
    never left the source (`Flow.fate == "not_sent"`) were dropped before a
    first hop was chosen, so they are not tracked.
    """
    ledger = Ledger()
    first_hop: dict[int, str] = {}
    send_t: dict[int, float] = {}
    for seq, t in flow.sent:
        hops = flow.hops(seq)
        if hops and hops[0].sender == flow.src and hops[0].to is not None:
            first_hop[seq] = hops[0].to
            send_t[seq] = t
    tracked = sorted(first_hop)

    # Every event that can judge a seqno, as (time, order, kind, payload).
    events: list[tuple[float, int, str, object]] = []
    for t, highest, covered in report_times(flow):
        ledger.reports.append(t)
        if report_arrives is not None and not report_arrives(t):
            continue
        events.append((t + report_delay_s, 0, "report", (highest, covered)))

    # The source's group deadlines, timed from each group's last send and the
    # source's own gap estimate at that send.
    gap: float | None = None
    prev_t: float | None = None
    group_last: dict[int, tuple[float, float | None]] = {}
    for seq in tracked:
        t = send_t[seq]
        if prev_t is not None:
            gap = _ewma(gap, t - prev_t)
        prev_t = t
        group_last[seq // GROUP] = (t, gap)
    for g, (t, g_gap) in group_last.items():
        events.append((t + timeout_s(g_gap), 1, "timeout", g))

    # A seqno leaving the ring: judged when seq + RING is sent.
    for seq in tracked:
        later = seq + RING
        if later in send_t:
            events.append((send_t[later], 2, "ring", seq))

    heapq.heapify(events)
    judged: set[int] = set()
    slots: dict[str, _Slot] = {}

    def verdict(seq: int, t: float, received: bool, by: str) -> None:
        if seq in judged or seq not in first_hop:
            return
        judged.add(seq)
        hop = first_hop[seq]
        ledger.verdicts.append(Verdict(seq, hop, t, received, by))
        slots.setdefault(hop, _Slot(hop)).add(t, received, ledger)

    while events:
        t, _, kind, payload = heapq.heappop(events)
        if kind == "report":
            highest, covered = payload  # type: ignore[misc]
            for seq in range(max(0, highest - RING + 1), highest + 1):
                # Only seqnos already sent when the report arrives: a report
                # ahead of the source is refused in the design.
                if seq in send_t and send_t[seq] <= t:
                    verdict(seq, t, seq in covered, "report")
        elif kind == "timeout":
            g = payload
            for seq in range(g * GROUP, g * GROUP + GROUP):  # type: ignore[operator]
                verdict(seq, t, False, "timeout")
        else:
            verdict(payload, t, False, "ring")  # type: ignore[arg-type]
    return ledger


@dataclasses.dataclass
class _Slot:
    hop: str
    ratio: float = 1.0
    last_fold_s: float = 0.0
    pending: list[bool] = dataclasses.field(default_factory=list)
    judged: int = 0
    alarmed: bool = False

    def add(self, t: float, received: bool, ledger: Ledger) -> None:
        self.pending.append(received)
        self.judged += 1
        if len(self.pending) < MIN_JUDGED:
            return
        window = sum(self.pending) / len(self.pending)
        self.pending.clear()
        decay = 0.5 ** ((t - self.last_fold_s) * 1000 / RATIO_HALF_LIFE_MS)
        decayed = 1.0 - (1.0 - self.ratio) * decay
        self.ratio = decayed / 2 + window / 2
        self.last_fold_s = t
        ledger.windows.append(Window(self.hop, t, window, self.ratio, self.judged))
        if (
            not self.alarmed
            and self.ratio < ALARM_BELOW
            and self.judged >= ALARM_MIN_JUDGED
        ):
            self.alarmed = True
            ledger.alarms.append(AlarmEvent(self.hop, t, True))
        elif self.alarmed and self.ratio > ALARM_CLEAR:
            self.alarmed = False
            ledger.alarms.append(AlarmEvent(self.hop, t, False))


def honest_low_windows(ledgers: Sequence[Ledger]) -> tuple[int, int]:
    """`(windows under the alarm threshold, all windows)` across `ledgers`."""
    low = sum(len(lg.low_windows()) for lg in ledgers)
    return low, sum(len(lg.windows) for lg in ledgers)
