"""Hopping sweep: what does a jammer pay per denied packet as a link hops
over more channels? Roadmap 1.3's metric, "attacker energy per denied packet,
hopping vs not", swept over the hop count.

**One link, one jammer.** Radio `a` streams to `b`, 200 m away, at
`RATE_HZ` from `STREAM_START_S`, both at 14 dBm with a sharp waterfall and
no fading, on a contended 50 kbit/s medium (a frame is about 6 ms, well
inside a `DWELL_S` dwell). The link either sits on one `WIDTH_HZ` channel
(a hop count of 1) or hops over `n` channels of that width evenly spaced
across `SPAN` (`hop_set`), every member in perfect step: time sync and
rendezvous are not modelled (`wayfinder_sim.hopping`). A jammer 200 m past
`b` is on through `JAM_WINDOW`. On the channel it covers at the base
power its noise reaches `b` as strong as `a`'s signal, under the 6 dB
capture margin, so every frame it overlaps is lost.

**Strategies** (`STRATEGIES`):

- `parked`: continuous noise on the link's first channel, at the base
  `POWER_DBM`.
- `parked_reactive`: the same, but keyed up for `HOLD_S` only on hearing a
  frame on that channel.
- `spread`: continuous noise over the whole `SPAN`, at the base power plus
  `10 log10(span / width)`, the boost that gives it the parked jammer's
  power per channel (`SPREAD_BOOST_DB`, 23.2 dB: 37.2 dBm, about 5 W).
- `spread_reactive`: the spread jammer, reactive. It listens across the whole
  span, so it hears every frame.

**Per run** (`HopRun`): the stream packets sent in `COUNTED_WINDOW`, the
jam window less half a second at each end and two whole hop cycles of the
largest hop set long (51.2 s), how many of those never arrived (`denied`), and the
energy the jammer radiated over the same stretch. `mj_per_denial` is that
energy over the denials, and `None` when it denied nothing. The same seed is
run again without the jammer, and only a packet that twin delivered counts as
a denial: on some seeds the receiver's OGMs fall on stream frames and lose
about 6% of them to half-duplex with no jammer at all (`baseline_lost`). A
denial counts whatever caused it: a packet lost to noise, or one the source
dropped because jammed OGMs had cost it the route.

**Results.** Seeds 0-4 (the seed draws the hop order and both radios' OGM
schedule) on each of four draws of the schedule (`--mac-offset` 0, 1000, 5000,
9000), hop counts 1 to 128. A range is over the four draws.
The share denied is the mean over the seeds, the price per denial the median
over the seeds that denied anything. Against a continuous jammer parked on one
channel, hopping does what it is for: the jammer denies 1/n of the traffic
(50.1-50.8% at 2 channels, 12.2-12.5% at 8, 0.8% at 128) and pays n times more per
denial (2.5 mJ on a fixed channel, 20 mJ over 8 channels, 80 mJ over 32,
322 mJ over 128: 128x). At 128 channels that rests on few denials, the
jammer's channel coming up twice in the window for two packets a dwell:
about four a seed. Spread over the span it denies everything at every hop count
for 521-522 mJ a denial, so it is the cheaper choice for the jammer only past
about `MAX_CHANNELS` (208) channels: by construction, since both pay for the
same power per channel, the crossover is the span over the channel width.

A reactive jammer pays only for what it hears. Parked on one channel it
denies the same 1/n as the continuous one, but its price per denial does not
grow with n: 0.25-0.31 mJ from 2 to 128 channels. Hopping cuts how much it can
deny, not what a denial costs it. On a fixed channel it pays less still,
0.12-0.13 mJ, because a jammed OGM also costs the source its route, and the packets
dropped for want of one cost the jammer nothing. Spread and reactive, it
denies everything at every hop count for 25-26 mJ a denial, about a
twentieth of what the continuous spread jammer pays. So hopping prices a continuous jammer
out; against one that listens before it transmits, what it buys is the 1/n
bound on a jammer parked on one channel, and a spread jammer that has to be
23.2 dB stronger.

Run: `uv run --group sim python sim/scenarios/hopping_sweep.py [--seeds N]
[--mac-offset N] [--jobs N] [--export DIR]`
"""

from __future__ import annotations

import dataclasses
import functools
import math
import statistics
from collections.abc import Iterable, Sequence

import wayfinder_py as wf
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.hopping import Hopping
from wayfinder_sim.interference import Band, Jammer, ReactiveJammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import MacSeed, Simulation
from wayfinder_sim.showcase import (
    Chart,
    Headline,
    Series,
    Showcase,
    write_showcase,
)
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.topology import shared_lan
from wayfinder_sim.traffic import Flow

SPAN: Band = (902.0e6, 928.0e6)
"""The US 915 MHz ISM band, which FCC 15.247 lets a hopper use."""
WIDTH_HZ = 125e3
"""One channel: a 125 kHz LoRa channel."""
MAX_CHANNELS = math.floor((SPAN[1] - SPAN[0]) / WIDTH_HZ)
"""The most channels of `WIDTH_HZ` that fit in `SPAN` without overlapping."""
HOP_COUNTS = (1, 2, 4, 8, 16, 32, 64, 128)
"""1 is a fixed channel; the rest hop."""
DWELL_S = 0.2
"""Time on each channel. Under FCC 15.247's 0.4 s per channel per 20 s at
50 or more channels."""
SEEDS = range(5)

POWER_DBM = 14.0
"""The link's radios, and the parked jammer: a like-for-like radio."""
SPREAD_BOOST_DB = 10.0 * math.log10((SPAN[1] - SPAN[0]) / WIDTH_HZ)
"""What a jammer spread over `SPAN` adds to keep the parked one's power per
channel: 23.2 dB."""
HOLD_S = 0.010
"""A reactive burst: longer than a frame's ~6 ms, so it covers the frame it
heard."""
REACTION_S = 0.001

RATE_HZ = 10.0
STREAM_START_S = 3.0
MARGIN_S = 0.5
"""Trimmed off each end of `JAM_WINDOW` before counting, so a packet in
flight at a switch is counted in neither state."""
COUNTED_S = 2 * max(HOP_COUNTS) * DWELL_S
"""How long denials and energy are counted for: 51.2 s, two whole cycles of
the largest hop set, so a whole number of cycles of every one in
`HOP_COUNTS`. The hop order is a repeated permutation, so a window that cuts
a cycle short sees the jammer's channel once or twice depending on where the
seed put it in the permutation rather than the fraction its length implies."""
JAM_WINDOW = (6.0, 6.0 + COUNTED_S + 2 * MARGIN_S)
COUNTED_WINDOW = (JAM_WINDOW[0] + MARGIN_S, JAM_WINDOW[1] - MARGIN_S)
"""Where a run's packets, denials and jammer energy are counted."""
TRICKLE = (200, 2000)

STRATEGIES = {
    "parked": "continuous, one channel",
    "parked_reactive": "reactive, one channel",
    "spread": "continuous, whole span",
    "spread_reactive": "reactive, whole span",
}
"""Strategy key to the name its chart series carries."""

_RADIO = FreeSpacePathLoss(
    freq_hz=(SPAN[0] + SPAN[1]) / 2.0,
    tx_power_dbm=POWER_DBM,
    noise_sigma_db=0.0,
    delivery_steepness=5.0,
)
_MEDIUM = Medium(phy=FixedRate(50_000))
_A = Static(Vec3(0.0, 0.0, 0.0))
_B = Static(Vec3(200.0, 0.0, 0.0))
_JAMMER_AT = Static(Vec3(400.0, 0.0, 0.0))
"""As far past `b` as `a` is before it: noise at `b` as strong as the
signal."""


def hop_set(n: int, *, seed: int) -> Hopping | None:
    """The link's hop set over `n` channels, or `None` for 1: a fixed link on
    `fixed_band()`."""
    if n == 1:
        return None
    return Hopping.evenly_spaced(
        SPAN, count=n, width_hz=WIDTH_HZ, dwell_s=DWELL_S, seed=seed
    )


def fixed_band() -> Band:
    """The channel a link with a hop count of 1 sits on: the span's centre."""
    centre = (SPAN[0] + SPAN[1]) / 2.0
    return (centre - WIDTH_HZ / 2.0, centre + WIDTH_HZ / 2.0)


@dataclasses.dataclass(frozen=True)
class HopRun:
    """One run: a strategy against a link hopping over `n` channels."""

    strategy: str
    n: int
    seed: int
    sent: int
    """Stream packets sent inside the counted window."""
    denied: int
    """Of those, how many never arrived but did in the jammer-free twin."""
    baseline_lost: int
    """Of those, how many the jammer-free twin lost too: not the jammer's."""
    energy_j: float
    """What the jammer radiated over the counted window."""
    clean_before: float
    """Delivery ratio between the stream starting and the jammer: 1 unless
    the link itself is lossy."""

    @property
    def denied_share(self) -> float:
        """Denials over the packets the jammer-free twin delivered."""
        deliverable = self.sent - self.baseline_lost
        return self.denied / deliverable if deliverable else 0.0

    @property
    def mj_per_denial(self) -> float | None:
        """Millijoules per denied packet; `None` if it denied none."""
        return self.energy_j * 1000.0 / self.denied if self.denied else None


def _jammer(strategy: str, band: Band, power_dbm: float) -> Jammer | ReactiveJammer:
    if strategy.startswith("spread"):
        band = SPAN
        power_dbm += SPREAD_BOOST_DB
    centre = (band[0] + band[1]) / 2.0
    if strategy.endswith("reactive"):
        return ReactiveJammer(
            "jammer",
            mobility=_JAMMER_AT,
            power_dbm=power_dbm,
            freq_hz=centre,
            band=band,
            active=JAM_WINDOW,
            reaction_s=REACTION_S,
            hold_s=HOLD_S,
        )
    return Jammer(
        "jammer",
        mobility=_JAMMER_AT,
        power_dbm=power_dbm,
        freq_hz=centre,
        band=band,
        active=JAM_WINDOW,
    )


def _simulate(
    hops: Hopping | None,
    band: Band,
    seed: int,
    jammer: Jammer | ReactiveJammer | None,
    mac_seed: MacSeed = None,
) -> Flow:
    """Stream `a` to `b` over `hops` (or the fixed `band`) with `jammer`
    added, if any; returns the flow. `mac_seed` is `Simulation`'s parameter of
    that name."""
    nodes = [
        Node("a", mobility=_A, trickle=TRICKLE),
        Node("b", mobility=_B, trickle=TRICKLE),
    ]
    links = shared_lan(
        ["a", "b"],
        _RADIO,
        medium=_MEDIUM,
        band=band if hops is None else None,
        hopping=hops,
    )
    sim = Simulation(nodes, links, seed=seed, mac_seed=mac_seed)
    flow = sim.stream(
        "a",
        "b",
        rate_hz=RATE_HZ,
        start_s=STREAM_START_S,
        duration_s=JAM_WINDOW[1] - STREAM_START_S,
    )
    if jammer is not None:
        sim.add_jammer(jammer)
    sim.run(until_s=JAM_WINDOW[1] + 1.0)
    return flow


def run_case(
    n: int,
    strategy: str,
    *,
    seed: int,
    power_dbm: float = POWER_DBM,
    mac_seed: MacSeed = None,
) -> HopRun:
    """Run `strategy` against a link over `n` channels. A parked jammer sits
    on the hop set's first channel (or the fixed link's one). `power_dbm` is
    the parked jammer's power; a spread one adds `SPREAD_BOOST_DB`.

    The same seed is run again without the jammer, and a denial is a packet
    that twin delivered and this run did not. On some seeds the receiver's
    OGMs fall on stream frames and lose about 6% of them to half-duplex,
    jammer or not; those are `baseline_lost`, not the jammer's. `mac_seed`
    draws both radios' OGM schedule, the same in the run and its twin."""
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}")
    hops = hop_set(n, seed=seed)
    band = fixed_band() if hops is None else hops.channels[0]
    jammer = _jammer(strategy, band, power_dbm)
    flow = _simulate(hops, band, seed, jammer, mac_seed)
    twin = _simulate(hops, band, seed, None, mac_seed)

    lo, hi = COUNTED_WINDOW
    counted = [seq for seq, t in flow.sent if lo <= t <= hi]
    return HopRun(
        strategy=strategy,
        n=n,
        seed=seed,
        sent=len(counted),
        denied=sum(
            1 for seq in counted if seq in twin.received and seq not in flow.received
        ),
        baseline_lost=sum(1 for seq in counted if seq not in twin.received),
        energy_j=jammer.energy_j(lo, hi),
        clean_before=flow.delivery_ratio(STREAM_START_S, JAM_WINDOW[0] - 0.1),
    )


def _run_seed(seed: int, hop_counts: Sequence[int], mac_offset: int) -> list[HopRun]:
    return [
        run_case(n, strategy, seed=seed, mac_seed=seed + mac_offset)
        for strategy in STRATEGIES
        for n in hop_counts
    ]


def run_sweep(
    seeds: Iterable[int] = SEEDS,
    hop_counts: Sequence[int] = HOP_COUNTS,
    *,
    mac_offset: int = 0,
    jobs: int = 1,
) -> list[HopRun]:
    """Every strategy against every hop count, on each seed, each seed on an
    OGM schedule of its own (`mac_seed = seed + mac_offset`)."""
    run = functools.partial(_run_seed, hop_counts=hop_counts, mac_offset=mac_offset)
    runs, _ = run_over(run, seeds, jobs=jobs)
    return runs


@dataclasses.dataclass(frozen=True)
class Cell:
    """A strategy at one hop count, over its seeds."""

    runs: int
    denied_share: float
    """Mean over the seeds."""
    mj_per_denial: float | None
    """Median over the seeds that denied anything; `None` if none did."""
    priced: int
    """How many seeds denied anything."""


def summarise(runs: Sequence[HopRun]) -> dict[tuple[str, int], Cell]:
    """`(strategy, n)` to its `Cell`."""
    groups: dict[tuple[str, int], list[HopRun]] = {}
    for r in runs:
        groups.setdefault((r.strategy, r.n), []).append(r)
    table = {}
    for key, rs in groups.items():
        prices = [r.mj_per_denial for r in rs if r.mj_per_denial is not None]
        table[key] = Cell(
            runs=len(rs),
            denied_share=statistics.fmean(r.denied_share for r in rs),
            mj_per_denial=statistics.median(prices) if prices else None,
            priced=len(prices),
        )
    return table


def _counts(runs: Sequence[HopRun]) -> list[int]:
    return sorted({r.n for r in runs})


def print_summary(runs: Sequence[HopRun]) -> None:
    table = summarise(runs)
    lossy = [r for r in runs if r.baseline_lost]
    print(
        f"{len(runs)} runs; {len(lossy)} lost packets with no jammer at all "
        "(not counted as denials)"
    )
    print(f"{'strategy':<17}{'n':>5}{'denied':>9}{'mJ/denial':>12}")
    for strategy in STRATEGIES:
        for n in _counts(runs):
            cell = table[(strategy, n)]
            price = "-" if cell.mj_per_denial is None else f"{cell.mj_per_denial:.3f}"
            print(f"{strategy:<17}{n:>5}{cell.denied_share:>9.1%}{price:>12}")


def showcase(runs: Sequence[HopRun], *, seeds: int) -> Showcase:
    """The results-page entry: hopping prices a continuous jammer out, and
    not a reactive one."""
    table = summarise(runs)
    counts = _counts(runs)
    top = max(counts)

    def price(strategy: str, n: int) -> float | None:
        return table[(strategy, n)].mj_per_denial

    def share(strategy: str, n: int) -> float:
        return table[(strategy, n)].denied_share

    def mj(value: float | None) -> str:
        return "-" if value is None else f"{value:.3g} mJ"

    parked_x = (
        price("parked", top) / price("parked", 1)
        if price("parked", top) and price("parked", 1)
        else None
    )
    hopping = [n for n in counts if n > 1]
    reactive = [price("parked_reactive", n) for n in hopping]
    reactive_priced = [p for p in reactive if p is not None]
    return Showcase(
        slug="hopping-sweep",
        title="What hopping costs a jammer",
        category="resilience",
        scenario="sim/scenarios/hopping_sweep.py",
        question=(
            "If a link hops over more channels, how much more does a jammer "
            "pay for each packet it denies?"
        ),
        headlines=[
            Headline(
                "-" if parked_x is None else f"{parked_x:.0f}x",
                f"what a continuous jammer on one channel pays per denial over "
                f"{top} channels, against a fixed one",
                f"{mj(price('parked', 1))} fixed, {mj(price('parked', top))} hopping; "
                f"it denies {share('parked', top):.1%} of the traffic",
            ),
            Headline(
                (
                    "-"
                    if not reactive_priced
                    else f"{min(reactive_priced):.2g}-{max(reactive_priced):.2g} mJ"
                ),
                "what a reactive jammer on one channel pays per denial, "
                f"at every hop count from {min(hopping, default=top)} to {top}",
                f"{mj(price('parked_reactive', 1))} on a fixed channel; "
                f"it denies {share('parked_reactive', top):.1%} over {top} channels",
            ),
            Headline(
                f"{SPREAD_BOOST_DB:.1f} dB",
                "more power denies every hop: spread over the whole band",
                f"{mj(price('spread', top))} a denial continuous, "
                f"{mj(price('spread_reactive', top))} reactive",
            ),
        ],
        summary=(
            "Hopping over n channels makes a continuous jammer on one channel pay "
            "about n times more per denied packet. A reactive one pays the same per "
            "denial at any n: hopping only bounds it to 1/n of the traffic."
        ),
        method=(
            f"Two radios 200 m apart at {POWER_DBM:g} dBm, streaming at "
            f"{RATE_HZ:g} packets/s on a 50 kbit/s medium, on one "
            f"{WIDTH_HZ / 1e3:g} kHz channel or hopping every {DWELL_S * 1000:g} ms "
            f"over n channels spread evenly across "
            f"{SPAN[0] / 1e6:g}-{SPAN[1] / 1e6:g} MHz, in perfect step (time sync "
            "and rendezvous are not modelled). A jammer 200 m past the receiver "
            f"is on for {JAM_WINDOW[1] - JAM_WINDOW[0]:g} s, counted over "
            f"{COUNTED_S:g} s, a whole number of hop cycles at every n: on one channel at "
            f"{POWER_DBM:g} dBm, where its noise arrives as strong as the signal, "
            f"or over the whole band {SPREAD_BOOST_DB:.1f} dB stronger, the same "
            "power per channel. A reactive jammer keys up for "
            f"{HOLD_S * 1000:g} ms {REACTION_S * 1000:g} ms after hearing a frame "
            "on the band it covers, and pays only for those bursts. A denial is "
            "a packet that never arrived, whether noise destroyed it or jammed "
            f"OGMs cost the source its route. Over {seeds} hop orders, the share "
            "denied is the mean and the price per denial the median."
        ),
        charts=[
            Chart(
                title="Jammer energy per denied packet vs. hop count",
                x_label="channels hopped over (1 = fixed)",
                y_label="energy per denied packet (mJ)",
                series=[
                    Series(name, counts, [price(s, n) for n in counts])
                    for s, name in STRATEGIES.items()
                ],
                x_log=True,
                caption="Reactive jammers pay only for their bursts.",
            ),
            Chart(
                title="Traffic denied vs. hop count",
                x_label="channels hopped over (1 = fixed)",
                y_label="share of packets denied",
                series=[
                    Series(name, counts, [share(s, n) for n in counts])
                    for s, name in STRATEGIES.items()
                ],
                x_log=True,
                y_range=(0.0, 1.0),
            ),
        ],
        table=[["strategy", "channels", "denied", "mJ per denial", "seeds priced"]]
        + [
            [
                STRATEGIES[s],
                n,
                round(table[(s, n)].denied_share, 4),
                None
                if table[(s, n)].mj_per_denial is None
                else round(table[(s, n)].mj_per_denial, 4),
                table[(s, n)].priced,
            ]
            for s in STRATEGIES
            for n in counts
        ],
        params={
            "seeds": seeds,
            "hop_counts": counts,
            "span_hz": list(SPAN),
            "channel_width_hz": WIDTH_HZ,
            "dwell_s": DWELL_S,
            "power_dbm": POWER_DBM,
            "spread_boost_db": round(SPREAD_BOOST_DB, 2),
            "hold_s": HOLD_S,
            "reaction_s": REACTION_S,
            "stream_rate_hz": RATE_HZ,
            "jam_window_s": list(JAM_WINDOW),
            "counted_window_s": list(COUNTED_WINDOW),
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    args = arguments(__doc__, seeds=len(SEEDS)).parse_args(argv)
    wf.init_tracing()

    runs = run_sweep(range(args.seeds), mac_offset=args.mac_offset, jobs=args.jobs)
    print_summary(runs)
    if args.export and runs:
        print(f"wrote {write_showcase(showcase(runs, seeds=args.seeds), args.export)}")


if __name__ == "__main__":
    main()
