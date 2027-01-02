"""Jammer sweep: where is the worst place to stand with a jammer, on many drawn
fields? Roadmap 1.5's worst-case jammer placement sweep.

`jammer_map.py` maps one fixed twelve-radio grid. This asks the same
question of fields drawn from a seed (`randomise.draw_field` over `RANGES`),
so the answer is about a population of layouts, and it compares the
placements an attacker with a map would actually try.

**One field, one power.** Every radio but the gateway (`GATEWAY`, radio
`n0`, placed at random like the rest) streams to it at `RATE_HZ` from
`STREAM_START_S`. A wideband noise `Jammer` of `power_dbm` switches on at
`JAM_ON_S` for `JAM_FOR_S`. A run's number is `JamRun.kept`: the share of
packets delivered while it was on, over the share delivered in the equal
stretch before. The ratio, not the raw share, because many drawn fields lose
a fifth of their packets with no jammer at all (#223), and that loss is not
the jammer's doing. Each placement is its own run of the same field and seed,
so the stretch before the jammer is identical in every one.

**Placements** (`placements`, one of `KINDS` each):

- `gateway`: beside the gateway (`BESIDE_M` east of it).
- `busiest_relay`: beside the radio other than the gateway that the most
  best paths *to the gateway* cross (`randomise.relay_load` with `towards`):
  the target an attacker reading the topology of a one-gateway mesh would
  pick. `Placement.share` records the share of the flows it carried.
- `standoff`: at each of `STANDOFFS_M` from the gateway, on the side away
  from the radios' centroid. What an attacker kept off the field's edge can
  still do.
- `grid`: a `GRID_N` × `GRID_N` grid over the field's square plus a tenth of
  its side on every edge. The search for anywhere worse than the above.

**Per field** (`FieldResult`): the worst `kept` over every placement, whether
beside the gateway was within `TIE` of it (`gateway_is_worst`), and the
stand-off reach: the farthest of `STANDOFFS_M` at which the jammer still
denied half the traffic (`reach_m`).

**Results.** Seeds 0-19 of `RANGES`, at `POWERS_DBM` (5 and 20 dBm; the
field's radios transmit 14 to 18 dBm), on each of three draws of the OGM
schedule (`--mac-offset` 0, 1000, 5000), under design 50's arrival timing at
the shared segment's 10 ms default delay (`build_simulation`). A range is over
the three draws, and every draw ran every placement, the grid included. Beside
the gateway was the worst placement tried on every field at both powers, with
one exception: on the second draw a 5 dBm jammer 100 m off seed 17's gateway
kept 2% where beside it kept 6%. Beside the gateway kept at most 2-6% at 5 dBm and 0% at
20 dBm. At 20 dBm many other spots tie it, so "worst" there means "no
better". The busiest relay towards the gateway carried a median 43% of the
field's flows. A 5 dBm jammer beside it kept a median 64-67% (under half on 8
of 20 fields): roughly the flows that never crossed the relay, and on several
fields less, because the jammer also deafens the relay's neighbours. Only on 6
to 10 of 20 did clearly more survive than missed the relay (`relay_rerouted`),
so the mesh routing around the relay is the exception here, not the rule. A
20 dBm one kept a median 0% from the same spot and under half on all 20. The
stand-offs show what power buys: reach. A 5 dBm jammer 100 m off the gateway
halved traffic on 13 or 14 of 20 fields, at 200 m on 4 and at 400 m on none. A
20 dBm one did so at 400 m on all 20 and at 800 m on 14. Median kept by
stand-off on the first draw (0, 100, 200, 400, 800 m): 5 dBm 0.00, 0.35, 0.91,
0.99, 1.00; 20 dBm 0.00, 0.00, 0.00, 0.02, 0.33. Under tick timing, on an
older build, the same sweep gave a relay median of 52-62%, halving at 100 m on
15 or 16 fields and at 800 m on 16 or 17, and the gateway never beaten: the
conclusions below hold under both. With no jammer at all `kept` stays within
about 8% of 1, far from these numbers. So on a single-gateway mesh what
decides the damage is how close to the gateway a jammer gets: the busiest
relay costs a weak jammer about a third of the traffic, the gateway costs it
nearly all of it. A second gateway is the defence this points at;
the sweep does not model one.

Run: `uv run --group sim python sim/scenarios/jammer_sweep.py [--seeds N]
[--mac-offset N] [--jobs N] [--export DIR]`
"""

from __future__ import annotations

import dataclasses
import functools
import math
import statistics
from collections.abc import Sequence

import wayfinder_py as wf
from wayfinder_sim.interference import Jammer
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.randomise import (
    ANTENNA_HEIGHT_M,
    FieldDraw,
    FieldRanges,
    draw_field,
    relay_load,
)
from wayfinder_sim.scenario import MacSeed, Simulation
from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase
from wayfinder_sim.sweep import arguments, run_over

RANGES = FieldRanges(
    tx_power_dbm=(14.0, 18.0),
    side_m=(800.0, 1500.0),
    delivery_steepness=(1.0, 1.0),
    mobile_fraction=(0.0, 0.0),
)
"""`reroute_sweep.RANGES` (a weaker radio over a wider square, so traffic
crosses relays, and a sharp 1/dB waterfall) with every radio static. A
placement is a position relative to the radios; on a moving field the spot
beside the gateway at the start is somewhere else by the time the jammer is
on, and the sweep would be measuring mobility."""

GATEWAY = "n0"
"""The radio every other one streams to."""

RATE_HZ = 2.0
STREAM_START_S = 20.0
JAM_ON_S = 40.0
JAM_FOR_S = 20.0
"""The stretch before the jammer (`STREAM_START_S` to `JAM_ON_S`) and the
stretch it is on are equal, so `kept` compares like with like."""

POWERS_DBM = (5.0, 20.0)
"""A few-milliwatt hobby jammer and a hundred-milliwatt unit, as in
`jammer_map.py`: one below the field's 14-18 dBm radios, one above."""

BESIDE_M = 5.0
STANDOFFS_M = (100.0, 200.0, 400.0, 800.0)
GRID_N = 6
GRID_MARGIN = 0.1
"""The grid's overhang past each edge of the square, as a share of its side."""

TIE = 0.02
"""How close to a field's worst `kept` the gateway placement must be to count
as the worst: two runs a packet or two apart are the same answer."""

HALVED = 0.5
"""A placement denies a field's traffic when it keeps under this share."""

REROUTE_MARGIN = 0.1
"""How far above `1 - share` a relay placement's `kept` must be before the
sweep says the mesh routed around the relay (`FieldResult.relay_rerouted`).
With no jammer at all `kept` wanders about ±8% between the two stretches, so
anything closer is the flows that never crossed the relay, not a reroute."""

SEEDS = tuple(range(20))

KINDS = ("gateway", "busiest_relay", "standoff", "grid")


@dataclasses.dataclass(frozen=True)
class Placement:
    """Where a jammer stands, and which of `KINDS` put it there."""

    kind: str
    x: float
    y: float
    standoff_m: float | None = None
    """Its distance from the gateway; set for `standoff` placements only."""
    target: str | None = None
    """The radio it stands beside, for `gateway` and `busiest_relay`."""
    share: float | None = None
    """For `busiest_relay`: the share of the gateway's flows whose best paths
    cross `target` (`relay_load` towards the gateway, over the flow count).
    If the mesh did nothing, deafening the relay would leave about
    `1 - share` of the traffic."""


@dataclasses.dataclass(frozen=True)
class JamRun:
    """One field, one jammer placement and power, measured."""

    seed: int
    power_dbm: float
    placement: Placement | None
    """`None` for a run with no jammer."""
    before: float
    """Share of every stream's packets delivered over the stretch before the
    jammer switches on."""
    during: float
    """The same share while it is on."""

    @property
    def kept(self) -> float:
        """`during` over `before`: how much of the traffic that got through
        without the jammer still did with it. 0 if nothing got through
        before."""
        return self.during / self.before if self.before else 0.0


@dataclasses.dataclass(frozen=True)
class FieldResult:
    """Every placement tried on one field at one power."""

    seed: int
    power_dbm: float
    runs: tuple[JamRun, ...]

    @property
    def worst(self) -> float:
        """The lowest `kept` of any placement."""
        return min(r.kept for r in self.runs)

    def _one(self, kind: str) -> JamRun:
        (run,) = [r for r in self.runs if r.placement and r.placement.kind == kind]
        return run

    def kept_at(self, kind: str) -> float:
        """`kept` of the one placement of `kind` (`gateway` or
        `busiest_relay`)."""
        return self._one(kind).kept

    def kept_at_standoff(self, standoff_m: float) -> float:
        """`kept` of the stand-off placement `standoff_m` from the gateway."""
        (run,) = [
            r
            for r in self.runs
            if r.placement
            and r.placement.kind == "standoff"
            and r.placement.standoff_m == standoff_m
        ]
        return run.kept

    @property
    def relay_share(self) -> float:
        """The share of the gateway's flows that crossed the busiest relay
        (`Placement.share`)."""
        share = self._one("busiest_relay").placement.share
        assert share is not None
        return share

    @property
    def relay_rerouted(self) -> bool:
        """Whether more of the traffic survived a jammer beside the busiest
        relay than the flows that never crossed it account for, by
        `REROUTE_MARGIN`: some of the relay's own flows found another way.
        A high `kept` alone does not say that; the relay may have carried
        few flows to begin with."""
        return self.kept_at("busiest_relay") > 1.0 - self.relay_share + REROUTE_MARGIN

    @property
    def gateway_is_worst(self) -> bool:
        """Whether beside the gateway was within `TIE` of the worst placement
        found."""
        return self.kept_at("gateway") <= self.worst + TIE

    def reach_m(self, threshold: float = HALVED) -> float:
        """The farthest stand-off from the gateway at which the jammer kept
        under `threshold` of the traffic; 0 if it did at none. The farthest,
        not the first gap: an attacker at that distance can do it, whatever
        the nearer ones measured."""
        return max(
            (
                r.placement.standoff_m
                for r in self.runs
                if r.placement
                and r.placement.kind == "standoff"
                and r.placement.standoff_m is not None
                and r.kept < threshold
            ),
            default=0.0,
        )


def placements(draw: FieldDraw) -> list[Placement]:
    """Every placement tried on `draw` (module docstring), in `KINDS` order."""
    points = [m.position(0.0) for m in draw.mobilities]
    gw_i = draw.names.index(GATEWAY)
    gw = points[gw_i]
    # Every flow ends at the gateway, so the relay that matters is the one
    # the most best paths *to it* cross, not the busiest over every pair.
    load = relay_load(points, draw.radio, towards=gw_i)
    busiest = max(
        (i for i, n in enumerate(draw.names) if n != GATEWAY),
        key=lambda i: (load[i], -i),
    )
    b = points[busiest]
    out = [
        Placement("gateway", gw.x + BESIDE_M, gw.y, target=GATEWAY),
        Placement(
            "busiest_relay",
            b.x + BESIDE_M,
            b.y,
            target=draw.names[busiest],
            share=load[busiest] / (len(draw.names) - 1),
        ),
    ]

    cx = statistics.fmean(p.x for p in points)
    cy = statistics.fmean(p.y for p in points)
    dx, dy = gw.x - cx, gw.y - cy
    norm = math.hypot(dx, dy)
    # A gateway at the centroid has no "away"; head east.
    ux, uy = (dx / norm, dy / norm) if norm > 1e-9 else (1.0, 0.0)
    out += [
        Placement("standoff", gw.x + ux * d, gw.y + uy * d, standoff_m=d)
        for d in STANDOFFS_M
    ]

    lo = -GRID_MARGIN * draw.side_m
    span = (1.0 + 2 * GRID_MARGIN) * draw.side_m
    axis = [lo + span * i / (GRID_N - 1) for i in range(GRID_N)]
    out += [Placement("grid", x, y) for y in axis for x in axis]
    return out


def build_simulation(draw: FieldDraw, *, mac_seed: MacSeed = None) -> Simulation:
    """A fresh run of `draw` on design 50's arrival timing, at the shared
    segment's 10 ms default transmit delay. `mac_seed` draws its OGM
    schedule (`FieldDraw.build_simulation`)."""
    return draw.build_simulation(mac_seed=mac_seed, timing="arrival")


def run_placement(
    draw: FieldDraw,
    placement: Placement | None,
    power_dbm: float,
    *,
    mac_seed: MacSeed = None,
) -> JamRun:
    """Stream every radio to the gateway on a fresh run of `draw`, switch a
    jammer on at `placement` (none if `None`), and measure delivery before
    and during. `mac_seed` draws the run's OGM schedule
    (`FieldDraw.build_simulation`)."""
    sim = build_simulation(draw, mac_seed=mac_seed)
    flows = [
        sim.stream(
            n,
            GATEWAY,
            rate_hz=RATE_HZ,
            start_s=STREAM_START_S,
            duration_s=JAM_ON_S + JAM_FOR_S - STREAM_START_S,
        )
        for n in draw.names
        if n != GATEWAY
    ]
    if placement is not None:
        sim.add_jammer(
            Jammer(
                "jammer",
                mobility=Static(Vec3(placement.x, placement.y, ANTENNA_HEIGHT_M)),
                power_dbm=power_dbm,
                freq_hz=draw.radio.freq_hz,
                active=(JAM_ON_S, JAM_ON_S + JAM_FOR_S),
            )
        )
    sim.run(until_s=JAM_ON_S + JAM_FOR_S + 1.0)

    def share(start: float, end: float) -> float:
        sent = got = 0
        for f in flows:
            for seq, t in f.sent:
                if start <= t < end:
                    sent += 1
                    got += seq in f.received
        return got / sent if sent else 0.0

    return JamRun(
        seed=draw.seed,
        power_dbm=power_dbm,
        placement=placement,
        before=share(STREAM_START_S, JAM_ON_S),
        during=share(JAM_ON_S, JAM_ON_S + JAM_FOR_S),
    )


def run_field(
    draw: FieldDraw, power_dbm: float, *, mac_seed: MacSeed = None
) -> FieldResult:
    """Every placement on `draw` at `power_dbm`, all on the OGM schedule
    `mac_seed` draws."""
    return FieldResult(
        seed=draw.seed,
        power_dbm=power_dbm,
        runs=tuple(
            run_placement(draw, p, power_dbm, mac_seed=mac_seed)
            for p in placements(draw)
        ),
    )


def _run_seed(seed: int, mac_offset: int) -> list[FieldResult]:
    draw = draw_field(seed, RANGES)
    return [run_field(draw, p, mac_seed=seed + mac_offset) for p in POWERS_DBM]


def run_sweep(
    seeds: Sequence[int] = SEEDS, *, mac_offset: int = 0, jobs: int = 1
) -> list[FieldResult]:
    """Every field of `seeds` at every power of `POWERS_DBM`, each on an OGM
    schedule of its own (`mac_seed = seed + mac_offset`)."""
    results, _ = run_over(
        functools.partial(_run_seed, mac_offset=mac_offset), seeds, jobs=jobs
    )
    return results


def _at(results: Sequence[FieldResult], power_dbm: float) -> list[FieldResult]:
    return [r for r in results if r.power_dbm == power_dbm]


def _powers(results: Sequence[FieldResult]) -> list[float]:
    return sorted({r.power_dbm for r in results})


def reach_counts(results: Sequence[FieldResult]) -> dict[float, int]:
    """For each of `STANDOFFS_M`, how many of `results` a jammer standing
    that far off the gateway halved: the run at that distance, not the
    field's `reach_m`, which also counts a field only halved from farther
    out."""
    return {
        d: sum(r.kept_at_standoff(d) < HALVED for r in results) for d in STANDOFFS_M
    }


def print_summary(results: Sequence[FieldResult]) -> None:
    """One block per power: the worst case, the gateway and relay targets,
    and the stand-off reach."""
    for power in _powers(results):
        rs = _at(results, power)
        n = len(rs)
        print(f"{power:.0f} dBm jammer, {n} fields")
        print(
            f"  beside the gateway was the worst found on "
            f"{sum(r.gateway_is_worst for r in rs)} of {n}; kept at most "
            f"{max(r.kept_at('gateway') for r in rs):.0%}"
        )
        relay = [r.kept_at("busiest_relay") for r in rs]
        print(
            f"  beside the busiest relay kept a median {statistics.median(relay):.0%}; "
            f"under half on {sum(k < HALVED for k in relay)} of {n}; its flows "
            f"a median {statistics.median(r.relay_share for r in rs):.0%} of the "
            f"field's; rerouted on {sum(r.relay_rerouted for r in rs)} of {n}"
        )
        reach = ", ".join(f"{d:.0f} m: {c}" for d, c in reach_counts(rs).items())
        print(f"  fields halved by a jammer at ... {reach}")
        for r in rs:
            print(
                f"    seed {r.seed:>2} worst {r.worst:.2f} gateway {r.kept_at('gateway'):.2f}"
                f" relay {r.kept_at('busiest_relay'):.2f} (share {r.relay_share:.2f}"
                f"{', rerouted' if r.relay_rerouted else ''})"
                f" reach {r.reach_m():.0f} m"
            )


def showcase(results: Sequence[FieldResult], *, seeds: int) -> Showcase:
    """The results-page entry: the gateway is the target, and a jammer's power
    buys distance from it."""
    weak, strong = min(_powers(results)), max(_powers(results))
    w, s = _at(results, weak), _at(results, strong)
    n = len(w)
    gw_worst = sum(r.gateway_is_worst for r in results)
    relay_median = statistics.median(r.kept_at("busiest_relay") for r in w)
    share_median = statistics.median(r.relay_share for r in w)
    rerouted = sum(r.relay_rerouted for r in w)
    w_reach, s_reach = reach_counts(w), reach_counts(s)
    far = max(STANDOFFS_M)

    def median_kept(rs: Sequence[FieldResult], d: float) -> float:
        return statistics.median(
            r.kept
            for f in rs
            for r in f.runs
            if r.placement and r.placement.standoff_m == d
        )

    return Showcase(
        slug="jammer-sweep",
        title="Where to stand with a jammer, on many fields",
        category="resilience",
        scenario="sim/scenarios/jammer_sweep.py",
        question=(
            "On a mesh with one gateway, which spot lets a jammer deny the most "
            "traffic, and how close does it have to get?"
        ),
        headlines=[
            Headline(
                f"{gw_worst} of {len(results)}",
                "fields and powers where no spot did worse than beside the gateway",
                f"of {GRID_N * GRID_N} grid positions, the busiest relay and {len(STANDOFFS_M)} stand-offs",
            ),
            Headline(
                f"{relay_median:.0%}",
                f"of traffic kept with a {weak:.0f} dBm jammer beside the busiest relay",
                f"median of {n} fields; it carried a median {share_median:.0%} of "
                f"their flows; clearly more survived than missed it on {rerouted} of {n}",
            ),
            Headline(
                f"{s_reach[far]} of {n}",
                f"fields a {strong:.0f} dBm jammer {far:.0f} m off the gateway halves",
                f"a {weak:.0f} dBm one at {STANDOFFS_M[0]:.0f} m: "
                f"{w_reach[STANDOFFS_M[0]]} of {n}",
            ),
        ],
        summary=(
            f"On {gw_worst} of {len(results)} runs no spot beat beside the "
            "gateway. A "
            f"{weak:.0f} dBm jammer {STANDOFFS_M[0]:.0f} m off the gateway halves "
            f"traffic on {w_reach[STANDOFFS_M[0]]} of {n} fields; a {strong:.0f} dBm "
            f"one {far:.0f} m off does on {s_reach[far]}."
        ),
        method=(
            f"{seeds} fields drawn from a seed: 6 to 24 static radios at 14 to 18 dBm "
            "over a 0.8 to 1.5 km square, with a sharp 1/dB waterfall. Every radio "
            f"streams to one gateway at {RATE_HZ:g} packets/s. A wideband noise jammer "
            f"of {weak:.0f} or {strong:.0f} dBm is on for {JAM_FOR_S:.0f} s; a reception "
            "survives only if it beats the jammer's power at the receiver by 6 dB. "
            "Each placement is its own run: beside the gateway, beside the radio the "
            "most best paths to the gateway cross, at "
            + ", ".join(f"{d:.0f}" for d in STANDOFFS_M)
            + " m from the gateway on the side away from the field, and on a "
            f"{GRID_N}x{GRID_N} grid over the square. The number is the share of "
            "traffic still delivered while it was on, over the share delivered in "
            "the equal stretch before, since many fields lose some packets with no "
            "jammer at all; with no jammer that ratio wanders about 8% either side "
            "of 1."
        ),
        charts=[
            Chart(
                title="Traffic kept vs. jammer distance from the gateway",
                x_label="jammer distance from the gateway (m)",
                y_label="share of traffic kept (median of fields)",
                series=[
                    Series(
                        f"{p:.0f} dBm",
                        [0.0, *STANDOFFS_M],
                        [
                            statistics.median(r.kept_at("gateway") for r in rs),
                            *(median_kept(rs, d) for d in STANDOFFS_M),
                        ],
                    )
                    for p, rs in ((strong, s), (weak, w))
                ],
                y_range=(0.0, 1.0),
                caption="0 m is beside the gateway; the rest stand on the side away from the radios.",
            ),
        ],
        table=[
            [
                "jammer",
                "fields",
                "gateway worst",
                "max kept, gateway",
                "median kept, busiest relay",
                "median share of flows through it",
                "relay rerouted",
                *(f"halved by a jammer at {d:.0f} m" for d in STANDOFFS_M),
            ]
        ]
        + [
            [
                f"{p:.0f} dBm",
                len(rs),
                sum(r.gateway_is_worst for r in rs),
                round(max(r.kept_at("gateway") for r in rs), 4),
                round(statistics.median(r.kept_at("busiest_relay") for r in rs), 4),
                round(statistics.median(r.relay_share for r in rs), 4),
                sum(r.relay_rerouted for r in rs),
                *reach_counts(rs).values(),
            ]
            for p, rs in ((weak, w), (strong, s))
        ],
        params={
            "seeds": seeds,
            "stream_rate_hz": RATE_HZ,
            "jam_on_s": JAM_ON_S,
            "jam_seconds": JAM_FOR_S,
            "jammer_powers_dbm": list(POWERS_DBM),
            "standoffs_m": list(STANDOFFS_M),
            "grid": GRID_N,
            "tie": TIE,
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    args = arguments(__doc__, seeds=len(SEEDS)).parse_args(argv)
    wf.init_tracing()

    results = run_sweep(range(args.seeds), mac_offset=args.mac_offset, jobs=args.jobs)
    print_summary(results)
    if args.export and results:
        print(
            f"wrote {write_showcase(showcase(results, seeds=args.seeds), args.export)}"
        )


if __name__ == "__main__":
    main()
