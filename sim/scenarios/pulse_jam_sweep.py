"""Pulse sweep: does a duty-cycle limit stop a jammer? Roadmap 1.3's metric,
"attacker energy per denied packet", for a jammer that keeps to the duty
cycle a regulation-compliant radio must.

EU 868 MHz radios may transmit for 1% of the time on most sub-bands and 10%
on one (`DUTIES`). A jammer that keeps to that limit, to pass as an ordinary
device or because its radio enforces it, can still choose how to spend its
share: a few long bursts, or many short ones. `hopping_sweep.py` priced a
continuous and a reactive jammer; this asks what pulse shape a duty-cycled
one should pick, and whether the limit protects the link at all.

**The link.** Two radios 200 m apart at `POWER_DBM` on 868 MHz, on a
contended LoRa `Medium` (`LoRaPhy` at each of `SFS`, 125 kHz, CR 4/5, 6 dB
capture). `a` streams to `b` at `RATE_HZ`, an interval incommensurate with
every pulse period, from a seed-drawn start, so where frames land against
the pulses is the seed's draw rather than a phase lock. The two radios keep
no duty cycle of their own: the limit studied is the jammer's. There is no
carrier sense, so the stream loses the frames that land on `b`'s own adverts
(and its re-flood of `a`'s) even with no jammer: about a fifth at SF7 and
half at SF9, whose frames are four times longer. A denial is counted only
against what that jammer-free twin delivered.

**The jammer.** An `Adversary` 200 m past `b` with a `duty_cycle`, jamming
at `POWER_DBM` (its noise as strong as the signal at `b`) through
`Simulation.jam(..., pulse=(on_s / duty, on_s))`, which raises if a pulse
breaks the duty cycle. Every pulse length in `ON_S` at every duty in
`DUTIES`, plus a continuous jammer (`duty` 1). The jammer is on over
`JAM_WINDOW`, a whole number of periods for every cell, so its time on there
(`adversary_stats(...).jam_s`) is exactly `duty` of the window and every cell
at one duty pays the same energy: radiated, `POWER_DBM` times time on.
This geometry jams one receiver only. At `b` the jammer is as strong as `a`,
so everything arriving at `b` is lost while it is on; at `a` the signal from
`b` (200 m) is 6.02 dB above the jammer (400 m), which clears the 6 dB
capture margin by 0.02 dB, so `b`'s frames reach `a` intact. Moving the
jammer or the margin slightly gives a different experiment, with both
receivers jammed.

**A denial** is a stream packet sent in `COUNTED_WINDOW` that the same seed's
jammer-free twin delivered and this run did not. `route_lost` counts the
denials the source never sent (`Flow.fate` `not_sent`): its route to `b`
had expired, as against packets destroyed on the air. `b`'s OGMs still
reach `a`; what the jammer destroys is `a`'s OGMs arriving at `b`, so `b`
never re-floods them and `a` never sees its link to `b` as bidirectional.

**What this model does not credit LoRa with.** A reception is lost if any
instant of it meets interference within the capture margin
(`interference.py`), however short. A real LoRa demodulator integrates over a
symbol (`symbol_s`: 1 ms at SF7, 4 ms at SF9), so a burst much shorter than a
symbol costs it a fraction of one symbol's energy, and with CR 4/7 or 4/8 a
whole lost symbol is corrected. So results for pulses under a symbol are
the model's most pessimistic, and the table gives every pulse's length in
symbols.

**Results.** Seeds 0-9. A pulsed jammer denies the whole link, on every
seed, once its pulses come at least once per frame airtime (`airtime_s`:
about 78 ms at SF7 and 260 ms at SF9, OGMs and stream frames alike), so no
gap between two pulses is long enough for a frame to cross. On this grid the
widest spacing that does it is 50 ms at SF7 and 200 ms at SF9, the steps just
under each airtime; the next ones, 100 ms and 500 ms, do not. It
then kills the route as a continuous jammer does (89% of SF7's denials and
94% of SF9's are packets the source never sent: `b` never hears `a`'s
OGMs, so `a` never sees the link as bidirectional)
for its duty cycle's share of the energy. At SF7 a continuous jammer pays
36 mJ per denied packet, a 10% one 3.6 mJ and a 1% one 0.36 mJ; at SF9, 57,
5.7 and 0.57 mJ. At 10% that takes pulses of 5 ms every 50 ms at SF7 (about
five symbols) and 20 ms every 200 ms at SF9 (about five symbols too): well
over a symbol, so the model's pessimism matters little there. At 1% the pulses must
be under a symbol to come that often (0.5 ms every 50 ms at SF7, 2 ms every
200 ms at SF9), which is where the model is least trustworthy; pulses about
a symbol long (1 ms every 100 ms at SF7, 5 ms every 500 ms at SF9) still deny
81% and 60% on average. Pulses spaced far wider than a frame deny about
(pulse + airtime) / period of the traffic, little more than their duty share
(1.2-2.7% at 1% for pulses of 0.1 s or longer, 11-13% at 10% for 1 s
pulses), at from about a third of a continuous jammer's price per denial
(36 mJ at SF7, 57 mJ at SF9) up to roughly the same: 16.7-50 mJ. The 1%
cells among them rest on one to three denials a seed, so their prices
(exactly 50.2, 25.1 or 16.7 mJ) count denials rather than measure a price. So a duty-cycle limit does not bound what a jammer denies; the frame
airtime does, and a longer airtime (a higher spreading factor) is an easier
target, not a harder one.

Run: `uv run --group sim python sim/scenarios/pulse_jam_sweep.py [--seeds N]
[--export DIR]`
"""

from __future__ import annotations

import argparse
import dataclasses
import functools
import math
import random
import statistics
from collections.abc import Iterable, Sequence
from pathlib import Path

import wayfinder_py as wf
from wayfinder_sim.adversary import Adversary
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.medium import LoRaPhy, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.showcase import (
    Chart,
    Headline,
    Series,
    Showcase,
    write_showcase,
)
from wayfinder_sim.topology import shared_lan
from wayfinder_sim.traffic import Flow

FREQ_HZ = 868e6
POWER_DBM = 14.0
"""The link's radios, and the jammer: a like-for-like radio, 25 mW."""
SFS = (7, 9)
"""Spreading factors: SF9's frames take about four times SF7's airtime."""
DUTIES = (0.1, 0.01)
"""The EU 868 MHz duty-cycle limits (ETSI EN 300 220): 10% on the
869.4-869.65 MHz sub-band, 1% on most of the rest."""
ON_S = (
    0.0002,
    0.0005,
    0.001,
    0.002,
    0.005,
    0.01,
    0.02,
    0.05,
    0.1,
    0.2,
    0.5,
    1.0,
)
"""Pulse lengths. Each is paired with every duty, its period `on_s / duty`,
from 2 ms (0.2 ms at 10%) to 100 s (1 s at 1%)."""
SEEDS = range(10)

RATE_HZ = 1.0 / (1.0 + math.sqrt(2.0) / 10.0)
"""About 0.88 packets/s. The interval, 1.141... s, is irrational in every
pulse period, so the stream's frames sweep every phase of the pulses rather
than locking onto one."""
STREAM_START_S = 3.0
JAM_WINDOW = (10.0, 210.0)
"""When the jammer is on: 200 s, a whole number of periods of every cell's
pulse (the longest is 100 s)."""
COUNTED_WINDOW = (JAM_WINDOW[0], JAM_WINDOW[1] - 0.5)
"""Stream packets sent in here are counted: the jam window, less the end,
where a frame still on the air when the jammer goes off is half-jammed."""
TRICKLE = (200, 2000)

_RADIO = FreeSpacePathLoss(
    freq_hz=FREQ_HZ,
    tx_power_dbm=POWER_DBM,
    noise_sigma_db=0.0,
    delivery_steepness=5.0,
)
_A = Static(Vec3(0.0, 0.0, 0.0))
_B = Static(Vec3(200.0, 0.0, 0.0))
_JAMMER_AT = Static(Vec3(400.0, 0.0, 0.0))
"""As far past `b` as `a` is before it: noise at `b` as strong as the
signal."""


def phy(sf: int) -> LoRaPhy:
    """The link's LoRa PHY at `sf`: 125 kHz, CR 4/5."""
    return LoRaPhy(sf=sf, bw_hz=125e3)


def symbol_s(sf: int) -> float:
    """One LoRa symbol at `sf`: what a real demodulator integrates over."""
    return phy(sf).symbol_s


@functools.cache
def airtime_s(sf: int) -> float:
    """How long `b`'s frames are on the air at `sf`, measured: its mean
    airtime over a minute of the jammer-free link, before the stream starts,
    when all it sends is OGMs. A stream frame is about as long. This is the
    gap a pulse train must leave for a frame to cross."""
    nodes = [
        Node("a", mobility=_A, trickle=TRICKLE),
        Node("b", mobility=_B, trickle=TRICKLE),
    ]
    medium = Medium(phy=phy(sf), capture_db=6.0)
    sim = Simulation(nodes, shared_lan(["a", "b"], _RADIO, medium=medium), seed=0)
    sim.run(until_s=60.0)
    stats = sim.radio_stats("b")
    return stats.tx_airtime_s / stats.tx_frames


@dataclasses.dataclass(frozen=True)
class PulseRun:
    """One run: a jammer at `duty` pulsing `on_s` (`None`: continuous)
    against the link at `sf`."""

    sf: int
    duty: float
    on_s: float | None
    seed: int
    sent: int
    """Stream packets sent in `COUNTED_WINDOW`."""
    denied: int
    """Of those, how many never arrived but did in the jammer-free twin."""
    route_lost: int
    """Of the denials, how many the source never sent, for want of a route."""
    baseline_lost: int
    """Of those sent, how many the twin lost too: not the jammer's."""
    jam_s: float
    """The adversary's own time on over `JAM_WINDOW`."""

    @property
    def period_s(self) -> float | None:
        """The pulse period; `None` for a continuous jammer."""
        return None if self.on_s is None else self.on_s / self.duty

    @property
    def energy_mj(self) -> float:
        """What it radiated over `JAM_WINDOW`, in millijoules."""
        return 10.0 ** (POWER_DBM / 10.0) * self.jam_s

    @property
    def denied_share(self) -> float:
        """Denials over the packets the jammer-free twin delivered."""
        deliverable = self.sent - self.baseline_lost
        return self.denied / deliverable if deliverable else 0.0

    @property
    def mj_per_denial(self) -> float | None:
        """Millijoules per denied packet; `None` if it denied none."""
        return self.energy_mj / self.denied if self.denied else None


def _simulate(
    sf: int, seed: int, jam: tuple[float, float | None] | None
) -> tuple[Flow, float]:
    """Stream `a` to `b` at `sf` with the jammer `jam` (`(duty, on_s)`) on,
    if any; returns the flow and the jammer's time on."""
    nodes = [
        Node("a", mobility=_A, trickle=TRICKLE),
        Node("b", mobility=_B, trickle=TRICKLE),
    ]
    medium = Medium(phy=phy(sf), capture_db=6.0)
    sim = Simulation(nodes, shared_lan(["a", "b"], _RADIO, medium=medium), seed=seed)
    start_s = STREAM_START_S + random.Random(seed).random() / RATE_HZ
    flow = sim.stream(
        "a",
        "b",
        rate_hz=RATE_HZ,
        start_s=start_s,
        duration_s=JAM_WINDOW[1] - start_s,
    )
    eve = None
    if jam is not None:
        duty, on_s = jam
        eve = Adversary("eve", _JAMMER_AT, duty_cycle=duty)
        sim.jam(
            eve,
            power_dbm=POWER_DBM,
            freq_hz=FREQ_HZ,
            start_s=JAM_WINDOW[0],
            duration_s=JAM_WINDOW[1] - JAM_WINDOW[0],
            pulse=None if on_s is None else (on_s / duty, on_s),
        )
    sim.run(until_s=JAM_WINDOW[1] + 1.0)
    return flow, (0.0 if eve is None else sim.adversary_stats(eve).jam_s)


@functools.cache
def _twin_delivered(sf: int, seed: int) -> frozenset[int]:
    """What the jammer-free run of `sf` and `seed` delivered: the same for
    every cell, so run once."""
    flow, _ = _simulate(sf, seed, None)
    return frozenset(flow.received)


def run_case(sf: int, duty: float, on_s: float | None, *, seed: int) -> PulseRun:
    """Run a jammer at `duty` pulsing `on_s` (`None` and `duty` 1:
    continuous) against the link at `sf`, and count it against the same
    seed's jammer-free twin."""
    flow, jam_s = _simulate(sf, seed, (duty, on_s))
    twin = _twin_delivered(sf, seed)
    lo, hi = COUNTED_WINDOW
    counted = [seq for seq, t in flow.sent if lo <= t < hi]
    denied = [seq for seq in counted if seq in twin and seq not in flow.received]
    return PulseRun(
        sf=sf,
        duty=duty,
        on_s=on_s,
        seed=seed,
        sent=len(counted),
        denied=len(denied),
        route_lost=sum(1 for seq in denied if flow.fate(seq) == "not_sent"),
        baseline_lost=sum(1 for seq in counted if seq not in twin),
        jam_s=jam_s,
    )


def cells(
    sfs: Sequence[int] = SFS,
    duties: Sequence[float] = DUTIES,
    on_s: Sequence[float] = ON_S,
) -> list[tuple[int, float, float | None]]:
    """Every `(sf, duty, on_s)` the sweep runs: each SF's continuous jammer,
    then every pulse at every duty."""
    return [(sf, 1.0, None) for sf in sfs] + [
        (sf, duty, on) for sf in sfs for duty in duties for on in on_s
    ]


def run_sweep(seeds: Iterable[int] = SEEDS) -> list[PulseRun]:
    """Every cell, on each seed."""
    return [
        run_case(sf, duty, on, seed=seed) for seed in seeds for sf, duty, on in cells()
    ]


@dataclasses.dataclass(frozen=True)
class Cell:
    """One `(sf, duty, on_s)` over its seeds."""

    runs: int
    denied_share: float
    """Mean over the seeds."""
    worst: float
    """The least any seed denied."""
    route_share: float
    """Of all its denials, the share lost for want of a route."""
    mj_per_denial: float | None
    """Median over the seeds that denied anything; `None` if none did."""


Key = tuple[int, float, float | None]


def summarise(runs: Sequence[PulseRun]) -> dict[Key, Cell]:
    """`(sf, duty, on_s)` to its `Cell`."""
    groups: dict[Key, list[PulseRun]] = {}
    for r in runs:
        groups.setdefault((r.sf, r.duty, r.on_s), []).append(r)
    table = {}
    for key, rs in groups.items():
        prices = [r.mj_per_denial for r in rs if r.mj_per_denial is not None]
        denied = sum(r.denied for r in rs)
        table[key] = Cell(
            runs=len(rs),
            denied_share=statistics.fmean(r.denied_share for r in rs),
            worst=min(r.denied_share for r in rs),
            route_share=sum(r.route_lost for r in rs) / denied if denied else 0.0,
            mj_per_denial=statistics.median(prices) if prices else None,
        )
    return table


TOTAL = 0.95
"""A cell "denies the link" if every seed denies at least this share: the
worst seed, not the mean, since a mean of 96% can hide a seed at 57%."""


def longest_total(table: dict[Key, Cell], sf: int, duty: float) -> float | None:
    """The longest pulse at `duty` that still denies the link at `sf`
    on every seed (`TOTAL`), or `None` if no pulse does."""
    hits = [
        on
        for (s, d, on), cell in table.items()
        if s == sf and d == duty and on is not None and cell.worst >= TOTAL
    ]
    return max(hits, default=None)


def print_summary(runs: Sequence[PulseRun]) -> None:
    table = summarise(runs)
    print(
        f"{'SF':>3}{'duty':>6}{'on ms':>8}{'period s':>10}{'symbols':>9}"
        f"{'denied':>8}{'worst':>7}{'route':>7}{'mJ/denial':>11}"
    )
    for (sf, duty, on), cell in sorted(
        table.items(), key=lambda kv: (kv[0][0], -kv[0][1], kv[0][2] or 0.0)
    ):
        price = "-" if cell.mj_per_denial is None else f"{cell.mj_per_denial:.3g}"
        on_ms = "cont" if on is None else f"{on * 1000:g}"
        period = "-" if on is None else f"{on / duty:g}"
        symbols = "-" if on is None else f"{on / symbol_s(sf):.2g}"
        print(
            f"{sf:>3}{duty:>6g}{on_ms:>8}{period:>10}{symbols:>9}"
            f"{cell.denied_share:>8.1%}{cell.worst:>7.1%}{cell.route_share:>7.0%}"
            f"{price:>11}"
        )


def showcase(runs: Sequence[PulseRun], *, seeds: int) -> Showcase:
    """The results-page entry: a duty-cycle limit does not bound what a
    jammer denies; the frame airtime does."""
    table = summarise(runs)
    sfs = sorted({r.sf for r in runs})
    duties = sorted({r.duty for r in runs if r.duty < 1.0}, reverse=True)

    def periods(sf: int, duty: float) -> list[float]:
        return sorted(on / duty for (s, d, on) in table if s == sf and d == duty and on)

    def cell(sf: int, duty: float, period: float) -> Cell:
        return table[(sf, duty, _on_for(table, sf, duty, period))]

    def ms(value: float | None) -> str:
        return "none" if value is None else f"{value * 1000:g} ms"

    headlines = []
    for duty in duties:
        shapes = []
        for sf in sfs:
            on = longest_total(table, sf, duty)
            shapes.append(
                f"SF{sf}: {ms(on)} every {ms(None if on is None else on / duty)}"
                + ("" if on is None else f" ({on / symbol_s(sf):.2g} symbols)")
            )
        # A total denial that needs pulses shorter than a symbol rests on the
        # model's most pessimistic case (any instant of interference loses
        # the frame), so the headline must say so, not only the method.
        sub_symbol = [
            sf
            for sf in sfs
            if (on := longest_total(table, sf, duty)) is not None and on < symbol_s(sf)
        ]
        claim = (
            f"duty cycle denies the whole link, for {duty:.0%} of a "
            "continuous jammer's energy per denial"
        )
        if sub_symbol:
            claim += (
                ", but only with pulses under a symbol ("
                + ", ".join(f"SF{sf}" for sf in sub_symbol)
                + "), which this model scores as a loss and a real "
                "demodulator would likely survive"
            )
        headlines.append(Headline(f"{duty:.0%}", claim, "; ".join(shapes)))
    headlines.append(
        Headline(
            " / ".join(f"{airtime_s(sf) * 1000:.0f} ms" for sf in sfs),
            "the frame airtime ("
            + ", ".join(f"SF{sf}" for sf in sfs)
            + "): pulses spaced no wider than it deny everything",
            "a longer airtime is an easier target, not a harder one",
        )
    )
    return Showcase(
        slug="pulse-jam-sweep",
        title="What a duty-cycle limit leaves a jammer",
        category="resilience",
        scenario="sim/scenarios/pulse_jam_sweep.py",
        question=(
            "If a jammer keeps to the 1% or 10% duty cycle a compliant "
            "868 MHz radio must, how much of a LoRa link can it still deny, "
            "and how should it spend its time on?"
        ),
        headlines=headlines,
        summary=(
            "A duty-cycled jammer denies the whole link if it pulses at least "
            "once per frame airtime, for its duty share of a continuous "
            "jammer's energy (at 1%, only with sub-symbol pulses). Airtime, "
            "not the limit, bounds denial."
        ),
        method=(
            f"Two radios 200 m apart at {POWER_DBM:g} dBm on 868 MHz, LoRa at "
            f"SF {', '.join(map(str, sfs))}, 125 kHz, CR 4/5 on a contended "
            f"medium with 6 dB capture, streaming at {RATE_HZ:.2f} packets/s "
            "from a seed-drawn start. A jammer 200 m past the receiver at "
            f"{POWER_DBM:g} dBm (its noise as strong as the signal there) is on "
            f"for {JAM_WINDOW[1] - JAM_WINDOW[0]:g} s, a whole number of pulse "
            "periods, in pulses of 0.2 ms to 1 s at its duty cycle, or "
            "continuously. A denial is a packet that the jammer-free twin of "
            "the same seed delivered and this run did not; energy is radiated "
            "power times the jammer's time on. A frame is lost if any instant "
            "of it meets interference, however short: a real demodulator, "
            "integrating over a symbol, survives a burst much shorter than one. "
            f"Over {seeds} seeds, the share denied is the mean and the price "
            "per denial the median."
        ),
        charts=[
            Chart(
                title="Traffic denied vs. pulse period",
                x_label="pulse period (s)",
                y_label="share of packets denied",
                series=[
                    Series(
                        f"SF{sf}, {duty:.0%} duty",
                        periods(sf, duty),
                        [cell(sf, duty, p).denied_share for p in periods(sf, duty)],
                    )
                    for sf in sfs
                    for duty in duties
                ],
                x_log=True,
                y_range=(0.0, 1.0),
                caption=(
                    "Each SF's curves fall where the period passes its frame "
                    "airtime, at either duty cycle."
                ),
            ),
            Chart(
                title="Jammer energy per denied packet vs. pulse period",
                x_label="pulse period (s)",
                y_label="energy per denied packet (mJ)",
                series=[
                    Series(
                        f"SF{sf}, {duty:.0%} duty",
                        periods(sf, duty),
                        [cell(sf, duty, p).mj_per_denial for p in periods(sf, duty)],
                    )
                    for sf in sfs
                    for duty in duties
                ],
                x_log=True,
                caption=(
                    "Where it denies everything, a pulsed jammer pays its "
                    "duty share of a continuous one's price."
                ),
            ),
        ],
        table=[
            [
                "SF",
                "duty",
                "pulse (ms)",
                "period (s)",
                "pulse (symbols)",
                "denied",
                "least denied",
                "by route loss",
                "mJ per denial",
            ]
        ]
        + [
            [
                sf,
                duty,
                None if on is None else round(on * 1000, 4),
                None if on is None else round(on / duty, 4),
                None if on is None else round(on / symbol_s(sf), 3),
                round(c.denied_share, 4),
                round(c.worst, 4),
                round(c.route_share, 4),
                None if c.mj_per_denial is None else round(c.mj_per_denial, 4),
            ]
            for (sf, duty, on), c in sorted(
                table.items(), key=lambda kv: (kv[0][0], -kv[0][1], kv[0][2] or 0.0)
            )
        ],
        params={
            "seeds": seeds,
            "spreading_factors": sfs,
            "duties": duties,
            "on_s": sorted({r.on_s for r in runs if r.on_s is not None}),
            "power_dbm": POWER_DBM,
            "freq_hz": FREQ_HZ,
            "stream_rate_hz": round(RATE_HZ, 6),
            "jam_window_s": list(JAM_WINDOW),
            "counted_window_s": list(COUNTED_WINDOW),
            "airtime_s": {f"sf{sf}": round(airtime_s(sf), 4) for sf in sfs},
        },
    )


def _on_for(table: dict[Key, Cell], sf: int, duty: float, period: float) -> float:
    return next(
        on
        for (s, d, on) in table
        if s == sf and d == duty and on and math.isclose(on / duty, period)
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=len(SEEDS))
    parser.add_argument(
        "--export", type=Path, help="write showcase JSON into this directory"
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    runs = run_sweep(range(args.seeds))
    print_summary(runs)
    if args.export and runs:
        print(f"wrote {write_showcase(showcase(runs, seeds=args.seeds), args.export)}")


if __name__ == "__main__":
    main()
