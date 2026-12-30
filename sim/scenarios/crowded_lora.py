"""Crowded LoRa channel: how many sensors fit on one channel before the mesh's
own routing chatter crowds out their data?

Topology — a gateway and N sensors scattered over a 1.5 km disc, all on one
868 MHz LoRa channel (SF7, 125 kHz), every node in range of most others::

          s3      s7
      s1      gw      s5
          s2   s6   s4

Each sensor reports a short reading to the gateway every couple of minutes.
That is a trivial data load — a few bytes per node per minute — and on its own
one LoRa channel would carry hundreds of such sensors. What it actually
carries is decided by two things the data never sees:

**The N² flood.** wayfinder floods every routing advert (OGM) out of every
interface, so on one shared segment each node re-broadcasts every other
node's advert once per Trickle round: N² frames per round where a classic
broadcast would cost N. That is the price of having no split-horizon (see
`CLAUDE.md`), and on a fast medium it is invisible.

**Two ceilings, and the lower one is not the obvious one.** Trickle fires
each round uniformly within `[I/2, I)`, so a round averages `0.75·I`, and the
channel carries `N²·T / (0.75·I)` of advert airtime (`T` one advert's airtime).

- *Duty cycle.* EU 868 MHz rules allow each radio 1% of airtime, and each
  node relays N adverts per round: `N·T / (0.75·I) ≤ 0.01`. Past that, adverts
  queue behind the off-time, queues overflow, routes age out.
- *Collisions.* LoRa radios do not listen before talking (pure ALOHA), so
  every reading risks landing on an advert. At channel load `G` a frame
  survives with probability `e^(-2G)`; keeping losses to 5% needs `G` under
  ~2.5%, so `N ≤ √(0.025 · 0.75·I / T)`.

For any advert interval slower than about half a minute at SF7 (where
`0.75·I/T` exceeds ~256) the second binds first, and it scales with the
*square root* of the advert
interval: slowing adverts tenfold buys ~3x the sensors, not 10x — the N²
flood (no split-horizon, see `CLAUDE.md`) is what turns a linear budget into
a square-root one.

The scenario sweeps N against several advert schedules and reports, for
each, delivered readings, how the airtime splits between routing and data,
and the largest N still delivering `TARGET_DELIVERY` — plotted against both
closed-form ceilings, so the simulation checks the arithmetic and the
arithmetic checks the simulation.

**Radio and timing.** It stands for either LoRa radio we drive, a RYLR998
module (`libs/rylr998`) or a raw SX126x (`libs/lora-link`), both of which
send the moment they are handed a frame: a transmit delay of 0
(`LORA_TX_DELAY_S`, design 50 §3.2). The published sweep still runs on
`timing="tick"`. It was held there under design 50 §4, because under arrival
timing the gateway and the other sensors answered an advert at the same
instant and the answers collided at the sensor that sent it (wf-qbii). A node
now waits a random time first, up to 2 s on LoRa (design 61), and arrival
timing delivers what tick timing does. Moving the published sweep over is
wf-t1ck. `--timing arrival` runs it the new way.

Run: `uv run --group sim python sim/scenarios/crowded_lora.py [--export DIR] [--timing arrival]`
"""

from __future__ import annotations

import functools
import itertools
import math
import random
from collections.abc import Sequence
from dataclasses import dataclass

import wayfinder_py as wf
from wayfinder_sim import forge
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.medium import LoRaPhy, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase
from wayfinder_sim.sweep import arguments, median_by, run_over
from wayfinder_sim.topology import shared_lan
from wayfinder_sim.traffic import Flow

GATEWAY = "gw"
RADIUS_M = 1500.0
FREQ_HZ = 868e6
TX_POWER_DBM = 14.0
PHY = LoRaPhy(sf=7, bw_hz=125e3)
DUTY_CYCLE = 0.01
REPORT_S = 120.0
READING = b"t=21.4,h=40"  # the payload size that matters, not the content

SENSOR_COUNTS = (2, 4, 6, 8, 10, 14, 20, 30)
ADVERT_I_MAX_S = (60, 300, 900, 1800)
MEASURE_S = 3600.0
TARGET_DELIVERY = 0.95
SEED = 0
LORA_TX_DELAY_S = 0.0
"""Both LoRa drivers send at once, with no listen-before-talk (design 50
§3.2), so a frame leaves the moment it reaches the head of the queue."""
TIMING = "tick"
"""The published sweep's timing: held on tick under design 50 §4 (see the
module docstring)."""


def lora_radio() -> FreeSpacePathLoss:
    """868 MHz free-space loss with a LoRa receiver's scale: SF7 at 125 kHz
    hears down to about -123 dBm, and its packet-error curve is a couple of
    dB wide."""
    return FreeSpacePathLoss(
        freq_hz=FREQ_HZ,
        tx_power_dbm=TX_POWER_DBM,
        rssi_floor_dbm=-123.0,
        rssi_ceiling_dbm=-83.0,
        delivery_steepness=1.0,
    )


def medium(duty_cycle: float = DUTY_CYCLE) -> Medium:
    return Medium(phy=PHY, duty_cycle=duty_cycle, capture_db=6.0, queue_limit=32)


def sensor_sites(n: int, seed: int = SEED) -> list[Vec3]:
    """`n` points uniform over the disc, reproducibly."""
    rng = random.Random(seed)
    sites = []
    for _ in range(n):
        r = RADIUS_M * math.sqrt(rng.random())
        a = rng.random() * 2 * math.pi
        sites.append(Vec3(r * math.cos(a), r * math.sin(a), 2.0))
    return sites


def trickle_for(i_max_s: float) -> tuple[int, int]:
    """An advert schedule settling at `i_max_s`, starting eight times faster."""
    i_max = int(i_max_s * 1000)
    return (i_max // 8, i_max)


@dataclass(frozen=True)
class ChannelRun:
    """One (sensor count, advert schedule) point."""

    sensors: int
    i_max_s: float
    delivery: float
    utilisation: float
    """Share of wall time the channel carried a transmission (summed over
    radios; overlapping transmissions count twice, as they cost twice)."""
    routing_airtime_s: float
    data_airtime_s: float
    other_airtime_s: float
    busiest_duty: float
    """The highest per-radio transmit share over the window — against the
    1% the rules allow."""
    queue_drops: int
    collisions: int
    measure_s: float

    @property
    def amplification(self) -> float:
        """Measured advert airtime over the quiet-channel steady state. Above
        one means contention is making the routers advertise faster: lost
        adverts let a router's last path to an originator expire, and losing
        that route resets its Trickle timers to their fastest interval. A
        purge that leaves another path does not (design 33)."""
        steady = steady_routing_airtime_s(
            self.sensors + 1, self.i_max_s, self.measure_s
        )
        return self.routing_airtime_s / steady if steady else 0.0


def build_simulation(
    n: int,
    i_max_s: float,
    *,
    seed: int = SEED,
    measure_s: float = MEASURE_S,
    duty_cycle: float = DUTY_CYCLE,
    timing: str = TIMING,
) -> tuple[Simulation, list[Flow], float]:
    """A gateway and `n` sensors on one LoRa channel, each sensor streaming a
    reading to the gateway every `REPORT_S` once the warm-up of two advert
    rounds is over. Returns the simulation, the flows, and the warm-up's end."""
    trickle = trickle_for(i_max_s)
    nodes = [Node(GATEWAY, mobility=Static(Vec3(0.0, 0.0, 10.0)), trickle=trickle)]
    names = [f"s{i + 1}" for i in range(n)]
    nodes += [
        Node(name, mobility=Static(site), trickle=trickle)
        for name, site in zip(names, sensor_sites(n, seed))
    ]
    link = shared_lan(
        [x.name for x in nodes],
        lora_radio(),
        medium=medium(duty_cycle),
        tx_delay_s=LORA_TX_DELAY_S,
    )
    sim = Simulation(nodes, link, seed=seed, timing=timing)

    warmup_s = 2 * i_max_s + 60.0
    rng = random.Random(seed + 1)
    flows = [
        sim.stream(
            name,
            GATEWAY,
            rate_hz=1.0 / REPORT_S,
            start_s=warmup_s + rng.random() * REPORT_S,
            duration_s=measure_s - REPORT_S,
        )
        for name in names
    ]
    return sim, flows, warmup_s


def run_point(
    n: int,
    i_max_s: float,
    *,
    seed: int = SEED,
    measure_s: float = MEASURE_S,
    duty_cycle: float = DUTY_CYCLE,
    timing: str = TIMING,
) -> ChannelRun:
    """Warm up for two advert rounds, then measure `measure_s` of readings."""
    sim, flows, warmup_s = build_simulation(
        n,
        i_max_s,
        seed=seed,
        measure_s=measure_s,
        duty_cycle=duty_cycle,
        timing=timing,
    )
    nodes = sim.node_names
    tap = sim.wiretap(sim.links[0].name or "")
    sim.run(until_s=warmup_s)
    tap.reset()
    before = {
        x: (
            sim.radio_stats(x).tx_airtime_s,
            sim.radio_stats(x).queue_drops,
            sim.radio_stats(x).collisions,
        )
        for x in nodes
    }
    sim.run(until_s=warmup_s + measure_s)

    sent = sum(len(f.sent) for f in flows)
    got = sum(len(f.received) for f in flows)
    routing = data = other = 0.0
    for frame in tap.frames:
        airtime = PHY.airtime_s(len(frame.raw))
        kind = frame.packet_type
        if kind in (forge.PACKET_OGM, forge.PACKET_KEEPALIVE):
            routing += airtime
        elif kind == forge.PACKET_UNICAST:
            data += airtime
        else:
            other += airtime
    duties = [
        (sim.radio_stats(x).tx_airtime_s - before[x][0]) / measure_s for x in nodes
    ]
    return ChannelRun(
        sensors=n,
        i_max_s=i_max_s,
        delivery=got / sent if sent else 0.0,
        utilisation=(routing + data + other) / measure_s,
        routing_airtime_s=routing,
        data_airtime_s=data,
        other_airtime_s=other,
        busiest_duty=max(duties),
        queue_drops=sum(sim.radio_stats(x).queue_drops - before[x][1] for x in nodes),
        collisions=sum(sim.radio_stats(x).collisions - before[x][2] for x in nodes),
        measure_s=measure_s,
    )


OGM_FRAME_LEN = forge.LINK_HEADER_LEN + 18 + 10
"""A relayed open-mesh advert on the wire: the 14-byte link header, the
18-byte OGM header, and the 10-byte previous-sender TVLV a relay appends (a
4-byte TVLV header and a MAC) — 42 bytes, which a wiretap confirms."""


def ogm_airtime_s() -> float:
    """Airtime of one relayed open-mesh advert."""
    return PHY.airtime_s(OGM_FRAME_LEN)


def steady_routing_airtime_s(
    nodes: int, i_max_s: float, window_s: float = MEASURE_S
) -> float:
    """Advert airtime over `window_s` on a quiet channel in steady state:
    `nodes²` adverts per mean Trickle round of `0.75·I`."""
    return nodes**2 * (window_s / (TRICKLE_MEAN_ROUND * i_max_s)) * ogm_airtime_s()


TRICKLE_MEAN_ROUND = 0.75
"""A Trickle fire lands uniformly in `[I/2, I)`: rounds average `0.75·I`."""


def duty_limited_n(i_max_s: float, duty_cycle: float = DUTY_CYCLE) -> float:
    """The N at which relaying N adverts per round uses a radio's whole
    duty-cycle budget: `N·T = duty · 0.75·I`."""
    return duty_cycle * TRICKLE_MEAN_ROUND * i_max_s / ogm_airtime_s()


def collision_limited_n(i_max_s: float, loss: float = 1.0 - TARGET_DELIVERY) -> float:
    """The N at which pure-ALOHA collisions with the advert flood alone cost
    a reading `loss`: survival is `e^(-2G)` at load `G = N²·T / (0.75·I)`."""
    load = -math.log(1.0 - loss) / 2.0
    return math.sqrt(load * TRICKLE_MEAN_ROUND * i_max_s / ogm_airtime_s())


SEEDS = (0, 1, 2)
"""Near its limit the channel is chaotic — one seed collapses where its
neighbour holds — so every point is the median-delivery run of several."""
PAGE_SEEDS = 15
"""Networks drawn per point for the page. Delivery falls slowly near the
target, so the median of three moved the capacity between 10 and 20 sensors
(wf-1s7d)."""


def median_run(
    n: int, i_max_s: float, seeds: Sequence[int] = SEEDS, *, timing: str = TIMING
) -> ChannelRun:
    """The run with the median delivery across `seeds`: a real run rather
    than an average of runs, so its airtime split still adds up."""
    return median_by(
        [run_point(n, i_max_s, seed=s, timing=timing) for s in seeds],
        key=lambda r: r.delivery,
    )


def _run_seeded(point: tuple[float, int, int], timing: str) -> list[ChannelRun]:
    """`run_point` for `run_over`: one `(i_max_s, sensors, seed)`."""
    i_max_s, n, seed = point
    return [run_point(n, i_max_s, seed=seed, timing=timing)]


def run_sweep(
    counts: Sequence[int] = SENSOR_COUNTS,
    schedules: Sequence[float] = ADVERT_I_MAX_S,
    seeds: Sequence[int] = range(PAGE_SEEDS),
    *,
    timing: str = TIMING,
    jobs: int = 1,
) -> list[ChannelRun]:
    """Every run of every (schedule, count) point, one per seed."""
    points = itertools.product(schedules, counts, seeds)
    return run_over(functools.partial(_run_seeded, timing=timing), points, jobs=jobs)[0]


def median_runs(runs: Sequence[ChannelRun]) -> list[ChannelRun]:
    """One run per (schedule, count) point: the one with the median delivery."""
    points: dict[tuple[float, int], list[ChannelRun]] = {}
    for r in runs:
        points.setdefault((r.i_max_s, r.sensors), []).append(r)
    return [median_by(p, key=lambda r: r.delivery) for p in points.values()]


def delivering(runs: Sequence[ChannelRun], i_max_s: float, n: int) -> tuple[int, int]:
    """How many of the runs at one point deliver `TARGET_DELIVERY`, and how
    many there are."""
    at_n = [r for r in runs if (r.i_max_s, r.sensors) == (i_max_s, n)]
    return sum(r.delivery >= TARGET_DELIVERY for r in at_n), len(at_n)


def capacity(runs: Sequence[ChannelRun], i_max_s: float) -> int | None:
    """Largest swept N at which at least half of the runs still deliver
    `TARGET_DELIVERY`, before the first at which they do not. A stricter share
    does not hold from one set of 15 networks to the next (wf-1s7d)."""
    best = None
    for n in sorted({r.sensors for r in runs}):
        good, of = delivering(runs, i_max_s, n)
        if not of or 2 * good < of:
            break
        best = n
    return best


def print_summary(runs: Sequence[ChannelRun]) -> None:
    """The median run of each point, and each schedule's capacity."""
    print(
        f"Crowded LoRa — SF7/125 kHz, {DUTY_CYCLE:.0%} duty cycle, one reading per {REPORT_S:.0f} s"
    )
    print(f"  one advert = {ogm_airtime_s() * 1000:.0f} ms on air")
    print(
        "  adverts  sensors  delivered  channel  busiest radio  routing share  advert amp.  queue drops"
    )
    for r in median_runs(runs):
        total = r.routing_airtime_s + r.data_airtime_s + r.other_airtime_s
        share = r.routing_airtime_s / total if total else 0.0
        print(
            f"  {r.i_max_s:>5.0f} s  {r.sensors:>7}  {r.delivery:>9.1%}  {r.utilisation:>7.1%}"
            f"  {r.busiest_duty:>13.2%}  {share:>13.0%}  {r.amplification:>10.2f}x  {r.queue_drops:>11}"
        )
    for i in sorted({r.i_max_s for r in runs}):
        print(
            f"  adverts every {i:.0f} s: {capacity(runs, i)} sensors at ≥{TARGET_DELIVERY:.0%} "
            f"in half the networks; "
            f"collision ceiling ≈ {collision_limited_n(i):.1f}, duty ceiling ≈ {duty_limited_n(i):.1f}"
        )


def _median_amp(runs: Sequence[ChannelRun]) -> float:
    """Median advert amplification over the points that still worked —
    collapsed points are dominated by queue drops, not by resets."""
    values = sorted(r.amplification for r in runs if r.delivery >= 0.5)
    if not values:
        raise RuntimeError(
            "no swept point delivered half its readings; nothing to measure"
        )
    return values[len(values) // 2]


def showcase(every: Sequence[ChannelRun]) -> Showcase:
    """The results-page entry, from any number of runs per point: each charted
    point is the median run, and capacity counts every run."""
    runs = median_runs(every)
    networks = len(every) // len(runs)
    schedules = sorted({r.i_max_s for r in runs})
    counts = sorted({r.sensors for r in runs})

    def label(i: float) -> str:
        return f"adverts every {i / 60:g} min" if i >= 120 else f"adverts every {i:g} s"

    def per_schedule(metric):
        return [
            Series(
                label(i),
                [r.sensors for r in runs if r.i_max_s == i],
                [metric(r) for r in runs if r.i_max_s == i],
            )
            for i in schedules
        ]

    fast, slow = schedules[0], schedules[-1]
    cap_fast, cap_slow = capacity(every, fast), capacity(every, slow)

    def cap_text(cap: int | None) -> str:
        # None: even the smallest count swept missed the target; the top of
        # the sweep still delivering means the real ceiling is higher.
        if cap is None:
            return f"<{counts[0]}"
        return f"{cap}+" if cap == counts[-1] else f"{cap}"

    def cap_detail(i: float) -> str:
        cap = capacity(every, i)
        n = counts[0] if cap is None else cap
        good, of = delivering(every, i, n)
        return (
            f"{good} of {of} random networks deliver ≥{TARGET_DELIVERY:.0%} "
            f"of readings at {n}"
        )

    return Showcase(
        slug="crowded-lora",
        title="Sensors on one LoRa channel",
        category="capacity",
        scenario="sim/scenarios/crowded_lora.py",
        question="How many battery sensors can share one LoRa channel before the network stops delivering?",
        headlines=[
            Headline(
                cap_text(cap_fast),
                f"sensors at {label(fast).replace('adverts every ', 'adverts every ')}",
                cap_detail(fast),
            ),
            Headline(
                cap_text(cap_slow),
                f"sensors at {label(slow)}",
                cap_detail(slow),
            ),
            Headline(
                f"{_median_amp(runs):.1f}x",
                "the advert airtime of a quiet channel",
                "only a lost route resets a router to its fastest rate",
            ),
        ],
        summary=(
            f"Routing adverts, not readings, fill the channel: every node repeats every advert, so "
            f"N sensors cost N² frames. A typical network manages {cap_text(cap_fast)} sensors with "
            f"{label(fast)} and {cap_text(cap_slow)} with {label(slow)}."
        ),
        method=(
            f"Each sensor sends one short reading every {REPORT_S / 60:g} minutes. LoRa radios don't "
            f"listen before they talk, so readings collide with advert traffic, and collisions bite "
            f"before the {DUTY_CYCLE:.0%} duty cycle does. A busy channel carries about "
            f"{_median_amp(runs):.1f}x the advert airtime of a quiet one: only a lost route resets a "
            f"router to its fastest rate. Use the closed-form ceiling as an upper bound and the "
            f"simulation for sizing; slower adverts also mean slower failover. "
            f"One {FREQ_HZ / 1e6:.0f} MHz LoRa channel (SF7, 125 kHz, CR 4/5) modelled with real time-on-air, "
            "pure-ALOHA collisions with a 6 dB capture margin, half-duplex radios and ETSI-style "
            f"per-transmission off-time for a {DUTY_CYCLE:.0%} duty cycle. Sensors are uniform over a "
            f"{RADIUS_M / 1000:g} km disc at {TX_POWER_DBM:.0f} dBm. Each point warms up for two advert rounds "
            f"and then measures one hour. Routing and data airtime are split by packet type from a "
            f"wiretap on the channel. Each point is the median-delivery run of {networks} networks, each with its "
            "own sensor sites and advert schedule. "
            "This showcase is still on the lab's older transmit timing, where a node sends only "
            "on its own tick, and will be re-measured under the new one."
        ),
        charts=[
            Chart(
                title="Readings delivered",
                x_label="sensors on the channel",
                y_label="delivery ratio",
                series=per_schedule(lambda r: r.delivery),
                y_range=(0.0, 1.0),
            ),
            Chart(
                title="Busiest radio's transmit share",
                x_label="sensors on the channel",
                y_label="share of time transmitting",
                series=per_schedule(lambda r: r.busiest_duty),
                caption=f"The legal ceiling is {DUTY_CYCLE:.0%}. A radio pinned there is queueing adverts it cannot send.",
            ),
            Chart(
                title=f"Where the airtime goes ({label(fast)})",
                x_label="sensors on the channel",
                y_label="seconds on air per hour",
                series=[
                    Series(
                        "routing adverts",
                        [r.sensors for r in runs if r.i_max_s == fast],
                        [r.routing_airtime_s for r in runs if r.i_max_s == fast],
                        kind="bar",
                    ),
                    Series(
                        "sensor readings",
                        [r.sensors for r in runs if r.i_max_s == fast],
                        [r.data_airtime_s for r in runs if r.i_max_s == fast],
                        kind="bar",
                    ),
                ],
            ),
            Chart(
                title="Advert load vs. a quiet channel",
                x_label="sensors on the channel",
                y_label="measured ÷ steady-state advert airtime",
                series=per_schedule(lambda r: r.amplification),
                caption="Above 1, contention makes routers re-advertise faster than scheduled; below 1, adverts are lost or held by the duty cycle.",
            ),
            Chart(
                title="Measured capacity vs. the arithmetic",
                x_label="advert interval (s)",
                y_label="sensors",
                series=[
                    Series(
                        "simulated (≥95% delivered by half the networks)",
                        schedules,
                        [
                            None if (c := capacity(every, i)) is None else float(c)
                            for i in schedules
                        ],
                        kind="line",
                    ),
                    Series(
                        "collision ceiling √(0.025·0.75I/T)",
                        schedules,
                        [collision_limited_n(i) for i in schedules],
                        kind="line",
                    ),
                ],
                x_log=True,
                caption=(
                    "Collisions bind long before the duty cycle does: its ceiling is "
                    f"{duty_limited_n(schedules[0]):.0f} to {duty_limited_n(schedules[-1]):.0f} sensors over "
                    "this range."
                ),
            ),
        ],
        table=[
            [
                "advert interval (s)",
                "sensors",
                "delivered",
                "busiest radio duty",
                "routing airtime (s/h)",
                "data airtime (s/h)",
                "queue drops",
            ]
        ]
        + [
            [
                r.i_max_s,
                r.sensors,
                round(r.delivery, 3),
                round(r.busiest_duty, 4),
                round(r.routing_airtime_s, 1),
                round(r.data_airtime_s, 1),
                r.queue_drops,
            ]
            for r in runs
        ],
        params={
            "phy": "LoRa SF7/125kHz CR4/5",
            "duty_cycle": DUTY_CYCLE,
            "report_interval_s": REPORT_S,
            "sensor_counts": list(SENSOR_COUNTS),
            "advert_i_max_s": list(ADVERT_I_MAX_S),
            "measure_s": MEASURE_S,
            "seeds": networks,
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = arguments(__doc__, seeds=PAGE_SEEDS, mac_offset=False)
    parser.add_argument("--quick", action="store_true", help="fewer points")
    parser.add_argument(
        "--timing",
        choices=("tick", "arrival"),
        default=TIMING,
        help="when a node sends (design 50); the published sweep is held on tick",
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    runs = (
        run_sweep((4, 8, 14), (60, 300), seeds=(0,), timing=args.timing)
        if args.quick
        else run_sweep(seeds=range(args.seeds), timing=args.timing, jobs=args.jobs)
    )
    print_summary(runs)
    if args.export:
        print(f"wrote {write_showcase(showcase(runs), args.export)}")


if __name__ == "__main__":
    main()
