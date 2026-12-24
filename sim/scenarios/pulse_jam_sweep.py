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
contended LoRa `Medium` (`LoRaPhy` at each of `SFS`, 125 kHz, each coding
rate in `CRS`, 6 dB capture). `a` streams to `b` at `RATE_HZ`, an interval incommensurate with
every pulse period, from a seed-drawn start. A frame leaves on its radio's
next tick, every `TICK_MS`, a grid that shares no factor with any pulse
period, so successive frames meet the pulses at every phase and no seed is
locked to one. The two radios keep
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

**Reception, symbol by symbol.** A LoRa demodulator integrates each
symbol (`symbol_s`: 1 ms at SF7, 4 ms at SF9) over its whole length, so the
model (`LoRaPhy.survives`) charges each symbol with the share of it a pulse
covers. Here the jammer is about as strong as the signal at `b` (0.24 dB
under it), so a symbol is lost once a pulse covers more than about 0.27 of
it, and a pulse under a quarter symbol costs nothing. The 8-symbol header
block, sent at CR 4/8, corrects one lost symbol; so do CR 4/7 and 4/8
payload blocks, while CR 4/5 and 4/6 blocks correct none; a lost preamble
or sync symbol is fatal.

These results rest on one assumption: a symbol is lost when its integrated
interference comes within the link's *frame* capture margin (6 dB) of the
signal. That is the co-channel LoRa figure, and it fits a jammer that
costs a symbol at about 0 dB. Against plain noise a LoRa demodulator has
processing gain (it demodulates down to about -7.5 dB SNR at SF7 and
-12.5 dB at SF9), so an equal-power *noise* source would need far longer
pulses: "half a symbol denies all of SF7" holds within this threshold, not
for every jammer of that power.

**The schedule.** A seed also draws both radios' Trickle jitter (`mac_seed`),
the same in a run and its twin. What this link loses with no jammer is its own
adverts, so it depends on when they go out: with the fixed MACs, one schedule
for every seed, SF9 seemed to lose 13.6 points by going from CR 4/5 to 4/7, and
it loses 8 to 9 (seeds 0-49, standard error under 1).

**Results.** Seeds 0-9 on each of four draws of the schedule (`--mac-offset` 0,
1000, 5000, 9000), with a 7 ms tick (`TICK_MS`), on `main` at 9ce29cc (offset 0
reads the same at 449e8b1). A range is over the four draws. Everything up to the
coding-rate paragraph is at CR 4/5, the sim's default. A pulsed jammer denies
the whole link, on every seed, once its pulses come at least once per frame
airtime (`airtime_s`: about 78 ms at SF7 and 260 ms at SF9, OGMs and stream
frames alike), so no gap between two pulses is long enough for a frame to
cross, and each pulse is long enough to cost a symbol. It then kills the route
as a continuous jammer does (88-89% of SF7's denials and 89-92% of SF9's are
packets the source never sent: `b` never hears `a`'s OGMs, so `a` never sees
the link as bidirectional), for its duty cycle's share of the energy. At SF7 a
continuous jammer pays 35-37 mJ per denied packet, a 10% one 3.5-3.7 mJ and a
1% one 0.36-0.37 mJ; at SF9, 57-61 and 5.7-6.1 mJ (continuous and 10%).

At 10%, pulses from half a symbol up deny everything: 0.5 to 5 ms every 5 to 50
ms at SF7, 2 to 20 ms every 20 to 200 ms at SF9. At 1% the duty cycle squeezes
the pulse: to come once per frame it may be at most 0.78 ms long at SF7 and 2.6
ms at SF9, under a symbol either way. At SF7, 0.5 ms every 50 ms (0.49 symbols)
still costs nearly every frame a symbol and denies 99.6% (97.8% on the worst
seed); 0.2 ms (0.2 symbols) denies nothing. At SF9 no pulse denies it all: the
pulses short enough to come once per frame (0.2-1 ms, at most 0.24 symbols)
deny nothing, and the best, 2 ms every 200 ms (0.49 symbols), denies 89-91% on
average (82% on the worst seed) at 0.66-0.67 mJ per denial. Its frames are a
little longer than the period, so about three in four meet only one pulse, and
those whose pulse lands in the header block survive it. The judgement that
every instant of interference lost a frame, which this sweep used before,
scored those cells 100%.

Pulses spaced far wider than a frame deny about (pulse + airtime) / period of
the traffic, little more than their duty share (0.9-4.1% at 1% for pulses of
0.2 s or longer, 11-16% at 10% for 1 s pulses), at from about a third of a
continuous jammer's price per denial up to roughly the same: 12.6-50 mJ. The 1%
cells among them rest on 0 to 5 denials a seed (one seed in 40 had 19), so
their prices count denials rather than measure a price. So a duty-cycle limit
does not bound what a jammer denies; the frame airtime does, and a longer
airtime (a higher spreading factor) is an easier target, not a harder one,
except where the limit forces pulses too short to cost a symbol, as at SF9 and
1%.

**The coding rate.** A slower code is judged by what the link keeps under the
jammer's best pulse (`worst_delivered`): the share of all packets sent that
arrive, which charges the code for its longer frames (SF7 78 to 112 ms, SF9 260
to 360 ms from 4/5 to 4/8) as well as crediting what it corrects. At 1%, CR 4/7
is the best code at both SFs, on every draw. At SF7 it turns the half-symbol
pulse that denied 99.6% into one that denies 24-26%, and the jammer's best
shape becomes 1-2 ms every 100-200 ms, which leaves 43-44% of all packets sent
where CR 4/5 left under 1%. At SF9 the best pulse leaves 24-26% (5 ms every 500
ms) where CR 4/5's left 9-10%. CR 4/8 corrects no more than 4/7 in this model
and is longer, so it leaves less: 37-39% and 20-22%. That is the code the
boards run: CR 4/5 is only the sim's default, and the WL55 and F411 relays are
configured at 4/8. CR 4/6 corrects nothing and only lengthens the frame: at SF9
its best 1% pulse denies 98-99% to CR 4/5's 89-91%.

The price is paid with no jammer at all (seeds 0-49): the jammer-free link
delivers 81-82% at SF7 CR 4/5 and 76% at 4/7, 48-49% at SF9 4/5 and 39-40% at
4/7. That loss is this model's: with no carrier sense, a longer frame lands on
more of the link's own adverts, and a radio that listens before it talks would
pay less. The denied share overstates what a slower code loses to the jammer's
longer pulses at SF9: the jammed run loses packets its twin delivered while
delivering others its twin lost, which on a link that already loses most of its
packets to its own adverts is most of the "denial". In delivered terms, 20 ms
every 2 s at 1% costs SF9 4 to 5 points of packets sent at CR 4/5 and 3 to 6 at
4/8, though the denied shares are 14-21% and 45-52%. A 10% jammer is untouched
by any code: its best pulse leaves 0% at every SF and coding rate, since it
puts several pulses in each block.

Run: `uv run --group sim python sim/scenarios/pulse_jam_sweep.py [--seeds N]
[--mac-offset N] [--export DIR]`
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
CRS = (1, 2, 3, 4)
"""Coding rates, `LoRaPhy.cr`: 4/5, 4/6, 4/7 and 4/8. The first is the
sim's default (the WL55 and F411 relays run 4/8); the rest ask whether a
slower code is a defence. In the model
4/7 and 4/8 correct one lost symbol per payload block, 4/5 and 4/6 none."""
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
pulse period. That alone does not sweep the pulses' phases, since a frame
leaves on its radio's next tick: `TICK_MS` is what keeps it from locking."""
STREAM_START_S = 3.0
JAM_WINDOW = (10.0, 210.0)
"""When the jammer is on: 200 s, a whole number of periods of every cell's
pulse (the longest is 100 s)."""
COUNTED_WINDOW = (JAM_WINDOW[0], JAM_WINDOW[1] - 0.5)
"""Stream packets sent in here are counted: the jam window, less the end,
where a frame still on the air when the jammer goes off is half-jammed."""
TRICKLE = (200, 2000)
TICK_MS = 7
"""How often each radio's router is ticked. The sim sends a frame only on a
tick, so frames leave on this grid (from a per-node phase). The tick derived
from `TRICKLE` would be 50 ms, and every pulse period here (`on_s / duty`,
all 2^a 5^b ms) is a multiple or divisor of it, so each seed's frames would
meet the pulses at one fixed phase for the whole run, and the seed would
measure that phase, not the pulse shape. 7 ms shares no factor with any
period, so successive frames step through every phase. A real node sends a
queued frame at once, with no grid at all; a short tick is also closer to
that."""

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


def phy(sf: int, cr: int = 1) -> LoRaPhy:
    """The link's LoRa PHY at `sf`: 125 kHz, coding rate `cr` (1: 4/5)."""
    return LoRaPhy(sf=sf, bw_hz=125e3, cr=cr)


def cr_name(cr: int) -> str:
    """`cr` as LoRa writes it: 1 is "4/5", 4 is "4/8"."""
    return f"4/{cr + 4}"


def symbol_s(sf: int) -> float:
    """One LoRa symbol at `sf`: what a real demodulator integrates over."""
    return phy(sf).symbol_s


@functools.cache
def airtime_s(sf: int, cr: int = 1) -> float:
    """How long `b`'s frames are on the air at `sf` and `cr`, measured: its mean
    airtime over a minute of the jammer-free link, before the stream starts,
    when all it sends is OGMs. A stream frame is about as long. This is the
    gap a pulse train must leave for a frame to cross."""
    nodes = [
        Node("a", mobility=_A, trickle=TRICKLE, tick_interval_ms=TICK_MS),
        Node("b", mobility=_B, trickle=TRICKLE, tick_interval_ms=TICK_MS),
    ]
    medium = Medium(phy=phy(sf, cr), capture_db=6.0)
    sim = Simulation(nodes, shared_lan(["a", "b"], _RADIO, medium=medium), seed=0)
    sim.run(until_s=60.0)
    stats = sim.radio_stats("b")
    return stats.tx_airtime_s / stats.tx_frames


@dataclasses.dataclass(frozen=True)
class PulseRun:
    """One run: a jammer at `duty` pulsing `on_s` (`None`: continuous)
    against the link at `sf` and coding rate `cr`."""

    sf: int
    cr: int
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
    delivered: int
    """Of those sent, how many arrived: what the link has left."""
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
    def delivered_share(self) -> float:
        """Packets that arrived over those sent: the defender's measure,
        which counts what a slower code costs the link with no jammer as
        well as what it saves under one."""
        return self.delivered / self.sent if self.sent else 0.0

    @property
    def free_share(self) -> float:
        """What the jammer-free twin delivered of those sent."""
        return 1.0 - self.baseline_lost / self.sent if self.sent else 0.0

    @property
    def mj_per_denial(self) -> float | None:
        """Millijoules per denied packet; `None` if it denied none."""
        return self.energy_mj / self.denied if self.denied else None


def _simulate(
    sf: int,
    seed: int,
    jam: tuple[float, float | None] | None,
    cr: int = 1,
    mac_seed: int | None = None,
) -> tuple[Flow, float]:
    """Stream `a` to `b` at `sf` and `cr` with the jammer `jam`
    (`(duty, on_s)`) on, if any; returns the flow and the jammer's time on.
    `mac_seed` is `Simulation`'s parameter of that name."""
    nodes = [
        Node("a", mobility=_A, trickle=TRICKLE, tick_interval_ms=TICK_MS),
        Node("b", mobility=_B, trickle=TRICKLE, tick_interval_ms=TICK_MS),
    ]
    medium = Medium(phy=phy(sf, cr), capture_db=6.0)
    sim = Simulation(
        nodes,
        shared_lan(["a", "b"], _RADIO, medium=medium),
        seed=seed,
        mac_seed=mac_seed,
    )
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
def _twin_delivered(
    sf: int, seed: int, cr: int = 1, mac_seed: int | None = None
) -> frozenset[int]:
    """What the jammer-free run of `sf`, `cr`, `seed` and `mac_seed` delivered:
    the same for every cell, so run once."""
    flow, _ = _simulate(sf, seed, None, cr, mac_seed)
    return frozenset(flow.received)


def run_case(
    sf: int,
    duty: float,
    on_s: float | None,
    *,
    seed: int,
    cr: int = 1,
    mac_seed: int | None = None,
) -> PulseRun:
    """Run a jammer at `duty` pulsing `on_s` (`None` and `duty` 1:
    continuous) against the link at `sf` and coding rate `cr`, and count it
    against the same seed's jammer-free twin at that coding rate. `mac_seed`
    draws both radios' OGM schedule, the same in the run and its twin."""
    flow, jam_s = _simulate(sf, seed, (duty, on_s), cr, mac_seed)
    twin = _twin_delivered(sf, seed, cr, mac_seed)
    lo, hi = COUNTED_WINDOW
    counted = [seq for seq, t in flow.sent if lo <= t < hi]
    denied = [seq for seq in counted if seq in twin and seq not in flow.received]
    return PulseRun(
        sf=sf,
        cr=cr,
        duty=duty,
        on_s=on_s,
        seed=seed,
        sent=len(counted),
        denied=len(denied),
        route_lost=sum(1 for seq in denied if flow.fate(seq) == "not_sent"),
        baseline_lost=sum(1 for seq in counted if seq not in twin),
        delivered=sum(1 for seq in counted if seq in flow.received),
        jam_s=jam_s,
    )


Key = tuple[int, int, float, float | None]
"""`(sf, cr, duty, on_s)`: one cell of the grid."""


def cells(
    sfs: Sequence[int] = SFS,
    crs: Sequence[int] = CRS,
    duties: Sequence[float] = DUTIES,
    on_s: Sequence[float] = ON_S,
) -> list[Key]:
    """Every `(sf, cr, duty, on_s)` the sweep runs: each link's continuous
    jammer, then every pulse at every duty."""
    return [(sf, cr, 1.0, None) for sf in sfs for cr in crs] + [
        (sf, cr, duty, on) for sf in sfs for cr in crs for duty in duties for on in on_s
    ]


def run_sweep(seeds: Iterable[int] = SEEDS, *, mac_offset: int = 0) -> list[PulseRun]:
    """Every cell, on each seed, each seed on an OGM schedule of its own
    (`mac_seed = seed + mac_offset`): another `mac_offset` is another draw of
    the schedules for the same seeds."""
    return [
        run_case(sf, duty, on, seed=seed, cr=cr, mac_seed=seed + mac_offset)
        for seed in seeds
        for sf, cr, duty, on in cells()
    ]


@dataclasses.dataclass(frozen=True)
class Cell:
    """One `(sf, cr, duty, on_s)` over its seeds."""

    runs: int
    denied_share: float
    """Mean over the seeds."""
    worst: float
    """The least any seed denied."""
    route_share: float
    """Of all its denials, the share lost for want of a route."""
    mj_per_denial: float | None
    """Median over the seeds that denied anything; `None` if none did."""
    delivered_share: float
    """Mean over the seeds of what arrived, of all sent."""
    free_share: float
    """Mean over the seeds of what the jammer-free twin delivered."""


def summarise(runs: Sequence[PulseRun]) -> dict[Key, Cell]:
    """`(sf, cr, duty, on_s)` to its `Cell`."""
    groups: dict[Key, list[PulseRun]] = {}
    for r in runs:
        groups.setdefault((r.sf, r.cr, r.duty, r.on_s), []).append(r)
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
            delivered_share=statistics.fmean(r.delivered_share for r in rs),
            free_share=statistics.fmean(r.free_share for r in rs),
        )
    return table


TOTAL = 0.95
"""A cell "denies the link" if every seed denies at least this share: the
worst seed, not the mean, since a mean of 96% can hide a seed at 57%."""


def longest_total(
    table: dict[Key, Cell], sf: int, duty: float, cr: int = 1
) -> float | None:
    """The longest pulse at `duty` that still denies the link at `sf` and
    `cr` on every seed (`TOTAL`), or `None` if no pulse does."""
    hits = [
        on
        for (s, c, d, on), cell in table.items()
        if s == sf and c == cr and d == duty and on is not None and cell.worst >= TOTAL
    ]
    return max(hits, default=None)


def worst_delivered(
    table: dict[Key, Cell], sf: int, cr: int, duty: float
) -> tuple[float, float]:
    """The jammer's best pulse at `duty` against the link at `sf` and `cr`,
    judged by what the link has left: `(on_s, delivered_share)` for the
    pulse that leaves the least. This is the measure a coding rate is
    chosen by, since it charges a slower code for its longer frames as well
    as crediting what it corrects."""
    on, cell = min(
        (
            (o, c)
            for (s, r, d, o), c in table.items()
            if s == sf and r == cr and d == duty and o is not None
        ),
        key=lambda oc: oc[1].delivered_share,
    )
    return on, cell.delivered_share


def _order(kv: tuple[Key, Cell]) -> tuple[int, int, float, float]:
    (sf, cr, duty, on), _ = kv
    return (sf, cr, -duty, on or 0.0)


def print_summary(runs: Sequence[PulseRun]) -> None:
    table = summarise(runs)
    print(
        f"{'SF':>3}{'CR':>5}{'duty':>6}{'on ms':>8}{'period s':>10}{'symbols':>9}"
        f"{'denied':>8}{'worst':>7}{'route':>7}{'mJ/denial':>11}{'left':>7}"
    )
    for (sf, cr, duty, on), cell in sorted(table.items(), key=_order):
        price = "-" if cell.mj_per_denial is None else f"{cell.mj_per_denial:.3g}"
        on_ms = "cont" if on is None else f"{on * 1000:g}"
        period = "-" if on is None else f"{on / duty:g}"
        symbols = "-" if on is None else f"{on / symbol_s(sf):.2g}"
        print(
            f"{sf:>3}{cr_name(cr):>5}{duty:>6g}{on_ms:>8}{period:>10}{symbols:>9}"
            f"{cell.denied_share:>8.1%}{cell.worst:>7.1%}{cell.route_share:>7.0%}"
            f"{price:>11}{cell.delivered_share:>7.1%}"
        )


def _cr_headline(table: dict[Key, Cell], sfs: list[int], crs: list[int]) -> Headline:
    """The coding-rate defence at the tightest duty cycle: the code that
    leaves the link the most under the jammer's best pulse, on every SF."""
    duties = sorted({d for (_, _, d, on) in table if on is not None})
    duty = duties[0]
    left = {
        (sf, cr): worst_delivered(table, sf, cr, duty)[1] for sf in sfs for cr in crs
    }
    best = max(crs, key=lambda cr: (min(left[(sf, cr)] for sf in sfs), -cr))
    base = crs[0]

    def free(sf: int, cr: int) -> float:
        return statistics.fmean(
            c.free_share for (s, r, _, _), c in table.items() if s == sf and r == cr
        )

    label = (
        f"at {duty:.0%} duty, the coding rate that leaves the link the most "
        "under the jammer's best pulse: "
        + "; ".join(
            f"SF{sf} keeps {left[(sf, best)]:.0%} "
            f"(CR {cr_name(base)}: {left[(sf, base)]:.0%})"
            for sf in sfs
        )
    )
    detail = (
        "it costs the jammer-free link "
        + ", ".join(
            f"SF{sf} {free(sf, base):.0%} to {free(sf, best):.0%}" for sf in sfs
        )
        + ", its longer frames colliding with more of the link's own adverts"
    )
    if len(duties) > 1:
        top = duties[-1]
        most = max(worst_delivered(table, sf, cr, top)[1] for sf in sfs for cr in crs)
        detail += f"; at {top:.0%} no coding rate leaves more than {most:.0%}"
    return Headline(f"CR {cr_name(best)}", label, detail)


def showcase(runs: Sequence[PulseRun], *, seeds: int) -> Showcase:
    """The results-page entry: a duty-cycle limit does not bound what a
    jammer denies; the frame airtime does. A slower code takes back the
    1% jammer's total denial, and nothing takes back a 10% one's."""
    full = summarise(runs)
    sfs = sorted({r.sf for r in runs})
    crs = sorted({r.cr for r in runs})
    base_cr = crs[0]
    table = {
        (sf, duty, on): c for (sf, cr, duty, on), c in full.items() if cr == base_cr
    }
    duties = sorted({r.duty for r in runs if r.duty < 1.0}, reverse=True)

    def periods(sf: int, duty: float) -> list[float]:
        return sorted(on / duty for (s, d, on) in table if s == sf and d == duty and on)

    def cell(sf: int, duty: float, period: float) -> Cell:
        return table[(sf, duty, _on_for(table, sf, duty, period))]

    def ms(value: float | None) -> str:
        return "none" if value is None else f"{value * 1000:g} ms"

    headlines = []
    for duty in duties:
        whole = {sf: longest_total(full, sf, duty, base_cr) for sf in sfs}
        shapes = []
        for sf in sfs:
            on = whole[sf]
            if on is not None:
                shapes.append(
                    f"SF{sf}: {ms(on)} every {ms(on / duty)} "
                    f"({on / symbol_s(sf):.2g} symbols)"
                )
            else:
                best_on, best = max(
                    (
                        (o, c)
                        for (s, d, o), c in table.items()
                        if s == sf and d == duty and o is not None
                    ),
                    key=lambda oc: oc[1].denied_share,
                )
                shapes.append(
                    f"SF{sf}: never all of it; at most {best.denied_share:.0%}, "
                    f"{ms(best_on)} every {ms(best_on / duty)}"
                )
        denies = [sf for sf in sfs if whole[sf] is not None]
        if not denies:
            claim = "duty cycle never denies the whole link"
        else:
            claim = (
                f"duty cycle denies the whole link, for {duty:.0%} of a "
                "continuous jammer's energy per denial"
            )
            if len(denies) < len(sfs):
                claim += " (" + ", ".join(f"SF{sf}" for sf in denies) + " only)"
        claim += f" at CR {cr_name(base_cr)}"
        headlines.append(Headline(f"{duty:.0%}", claim, "; ".join(shapes)))
    headlines.append(
        Headline(
            " / ".join(f"{airtime_s(sf, base_cr) * 1000:.0f} ms" for sf in sfs),
            "the frame airtime ("
            + ", ".join(f"SF{sf}" for sf in sfs)
            + "): pulses spaced no wider than it, and over about a quarter "
            "symbol long, deny everything",
            "a longer airtime is an easier target, not a harder one",
        )
    )
    if len(crs) > 1 and duties:
        headlines.append(_cr_headline(full, sfs, crs))
    charts = [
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
                f"At CR {cr_name(base_cr)}. Each SF's curves fall where the "
                "period passes its frame airtime, at either duty cycle."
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
                f"At CR {cr_name(base_cr)}. Where it denies everything, a "
                "pulsed jammer pays its duty share of a continuous one's price."
            ),
        ),
    ]
    if len(crs) > 1 and duties:
        xs = [float(cr + 4) for cr in crs]
        charts.append(
            Chart(
                title="What the link keeps vs. coding rate",
                x_label="coding rate (4/x)",
                y_label="share of packets delivered",
                series=[
                    Series(
                        f"SF{sf}, no jammer",
                        xs,
                        [
                            statistics.fmean(
                                c.free_share
                                for (s, r, _, _), c in full.items()
                                if s == sf and r == cr
                            )
                            for cr in crs
                        ],
                    )
                    for sf in sfs
                ]
                + [
                    Series(
                        f"SF{sf}, {duty:.0%} jammer's best pulse",
                        xs,
                        [worst_delivered(full, sf, cr, duty)[1] for cr in crs],
                    )
                    for sf in sfs
                    for duty in duties
                ],
                y_range=(0.0, 1.0),
                caption=(
                    "The least any pulse shape leaves. CR 4/7 and 4/8 correct "
                    "a lost symbol per block; 4/6 corrects none and only "
                    "lengthens the frame."
                ),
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
            "how should it spend its time on, and does a slower coding rate "
            "take any of it back?"
        ),
        headlines=headlines,
        summary=(
            "Pulsing once per frame airtime, a duty-cycled jammer denies the "
            "whole link for its duty share of a continuous one's energy. CR "
            "4/7 takes much of a 1% jammer's denial back; against 10% no code "
            "helps."
        ),
        method=(
            f"Two radios 200 m apart at {POWER_DBM:g} dBm on 868 MHz, LoRa at "
            f"SF {', '.join(map(str, sfs))}, 125 kHz, CR "
            f"{', '.join(cr_name(cr) for cr in crs)} on a contended "
            f"medium with 6 dB capture, streaming at {RATE_HZ:.2f} packets/s "
            "from a seed-drawn start, with each seed also drawing the radios' "
            "random advert timing, each frame leaving on its radio's next "
            f"{TICK_MS} ms tick (a grid sharing no factor with any pulse "
            "period, so frames meet the pulses at every phase). A jammer "
            f"200 m past the receiver at {POWER_DBM:g} dBm (its noise as strong as the signal there) is on "
            f"for {JAM_WINDOW[1] - JAM_WINDOW[0]:g} s, a whole number of pulse "
            "periods, in pulses of 0.2 ms to 1 s at its duty cycle, or "
            "continuously. A denial is a packet that the jammer-free twin of "
            "the same seed and coding rate delivered and this run did not; "
            "energy is radiated "
            "power times the jammer's time on. Reception is judged symbol by "
            "symbol: a burst counts with the share of each symbol it covers, "
            "a symbol is lost when that falls within the capture margin, the "
            "header block corrects one lost symbol, CR 4/7 and 4/8 payload "
            "blocks one each, and CR 4/5 and 4/6 blocks none. "
            "A coding rate is judged by the share of all packets sent that "
            "arrive under the jammer's best pulse, since a slower code also "
            "lengthens every frame; with no carrier sense, a longer frame "
            "collides with more of the link's own adverts, so that cost is "
            "this model's and would be smaller with listen-before-talk. "
            "This assumes a jammer that costs a symbol within the 6 dB "
            "co-channel capture margin; against plain noise LoRa has "
            "processing gain (about -7.5 dB SNR at SF7, -12.5 dB at SF9), so "
            "a noise source of the same power would deny less. "
            f"Over {seeds} seeds, the share denied is the mean and the price "
            "per denial the median."
        ),
        charts=charts,
        table=[
            [
                "SF",
                "CR",
                "duty",
                "pulse (ms)",
                "period (s)",
                "pulse (symbols)",
                "denied",
                "least denied",
                "by route loss",
                "mJ per denial",
                "delivered",
            ]
        ]
        + [
            [
                sf,
                cr_name(cr),
                duty,
                None if on is None else round(on * 1000, 4),
                None if on is None else round(on / duty, 4),
                None if on is None else round(on / symbol_s(sf), 3),
                round(c.denied_share, 4),
                round(c.worst, 4),
                round(c.route_share, 4),
                None if c.mj_per_denial is None else round(c.mj_per_denial, 4),
                round(c.delivered_share, 4),
            ]
            for (sf, cr, duty, on), c in sorted(full.items(), key=_order)
        ],
        params={
            "seeds": seeds,
            "spreading_factors": sfs,
            "coding_rates": [cr_name(cr) for cr in crs],
            "duties": duties,
            "on_s": sorted({r.on_s for r in runs if r.on_s is not None}),
            "power_dbm": POWER_DBM,
            "freq_hz": FREQ_HZ,
            "stream_rate_hz": round(RATE_HZ, 6),
            "jam_window_s": list(JAM_WINDOW),
            "counted_window_s": list(COUNTED_WINDOW),
            "airtime_s": {
                f"sf{sf}_cr{cr_name(cr)}": round(airtime_s(sf, cr), 4)
                for sf in sfs
                for cr in crs
            },
        },
    )


def _on_for(
    table: dict[tuple[int, float, float | None], Cell],
    sf: int,
    duty: float,
    period: float,
) -> float:
    return next(
        on
        for (s, d, on) in table
        if s == sf and d == duty and on and math.isclose(on / duty, period)
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=len(SEEDS))
    parser.add_argument(
        "--mac-offset",
        type=int,
        default=0,
        help="draw every seed's OGM schedule from seed + this",
    )
    parser.add_argument(
        "--export", type=Path, help="write showcase JSON into this directory"
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    runs = run_sweep(range(args.seeds), mac_offset=args.mac_offset)
    print_summary(runs)
    if args.export and runs:
        print(f"wrote {write_showcase(showcase(runs, seeds=args.seeds), args.export)}")


if __name__ == "__main__":
    main()
