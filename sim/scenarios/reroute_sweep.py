"""Reroute sweep: kill the relay a flow is crossing, on many drawn fields, and
measure how long delivery takes to come back. Roadmap 1.5's second sweep.

`failover.py` asks the same question of one fixed twelve-radio grid. This
asks it of fields drawn from a seed (`randomise.draw_field` over `RANGES`:
6 to 24 radios, some moving, a drawn channel), so the answer is about a
population of topologies rather than one.

**One failure per field and setting.**

1. *Pick the flow.* The field runs with no traffic and default settings
   until `FAIL_AT_S`. Among the ordered radio pairs whose noiseless direct
   link is below `CONNECTED_DELIVERY` (so they cannot simply go direct),
   whose live route has at least one relay, and who still reach each other
   over the noiseless map without that relay, it takes the pair whose route
   has the strongest weakest link (`pick_flow`). The strongest route is
   chosen because a lossy one never shows *sustained* delivery, before the
   failure or after it, so it has no reroute time to measure. A field with
   no such pair is reported and skipped.
2. *Fail its relay.* For each keep-alive setting, a fresh run of the same
   field streams that pair at `RATE_HZ` from `STREAM_START_S`. At
   `FAIL_AT_S` the run reads the flow's own route and powers off its first
   relay for good. Each setting kills the relay *its own* flow is crossing,
   which is usually but not always the same radio: keep-alive traffic draws
   on the channel's random stream, so routes can settle differently. What is
   paired across settings is the field and the flow, not the victim.
3. *Measure.* Time to reroute is `Flow.restored_after`: from the power-off
   until 95% of packets arrive over a 2 s window, the same measure as
   `failover.py`.

**Every failure lands in exactly one outcome** (`classify`), and the summary
counts each, so a failure the time cannot be measured on is reported, not
dropped:

- `no_route`: the flow had no route at `FAIL_AT_S` in this run (not
  converged, or a mobile radio drove out of reach). Recorded, not raised:
  on a drawn field it is a property of the field, not a broken scenario.
- `direct`: the flow was going direct at `FAIL_AT_S`, so there was no relay
  to kill. Nothing is failed.
- `no_alternative`: without the victim, the noiseless map at `FAIL_AT_S` has
  no path between the pair. The relay is still killed, but there was
  nothing to reroute to.
- `unhealthy`: under `HEALTHY_DELIVERY` delivered over the
  `HEALTH_WINDOW_S` before the failure. Delivery that was not sustained
  before cannot be "restored".
- `rerouted`: delivery was sustained again within the run (`END_S`).
- `not_restored`: a healthy flow with somewhere to go that never steadied
  again before `END_S`.

The last two are `MEASURED`. A not-restored failure took longer than the
window, so the statistics treat it as censored rather than missing: it sorts
above every reroute (`math.inf`), a median it lands on is reported as "over
a minute", and so is a worst case it is part of. Leaving it out would make
the slowest setting look fastest.

**Settings are compared on the same fields** (`pair`). Whether a failure is
measured depends on its run (a flow healthy under one setting can be lossy
under another), so each setting's own measured set is a different sample of
fields. The headline numbers use only the fields measured under every
setting; the per-setting counts of every outcome are reported beside them.

Many flows are `unhealthy`: even a static field with a sharp waterfall often
delivers only 70-90% across three or four hops before anything fails. That
share is itself reported, as a result, not hidden as an exclusion.

Overhead is every frame sent per radio per second before the stream starts,
as in `failover.py`.

Run: `uv run --group sim python sim/scenarios/reroute_sweep.py [--seeds N]
[--export DIR]`
"""

from __future__ import annotations

import argparse
import dataclasses
import itertools
import math
import statistics
from collections.abc import Sequence
from pathlib import Path

import wayfinder_py as wf
from wayfinder_sim.randomise import (
    CONNECTED_DELIVERY,
    FieldDraw,
    FieldRanges,
    draw_field,
)
from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase

RANGES = FieldRanges(
    tx_power_dbm=(14.0, 18.0), side_m=(800.0, 1500.0), delivery_steepness=(1.0, 1.0)
)
"""The default ranges with a weaker radio over a larger square, and a sharp
waterfall.

- *Weaker and wider*: the default fields are too shallow for this question.
  On seeds 0-5 only two have a pair out of direct range, so most have no
  relay a flow must cross. These give every one of seeds 0-19 such a pair,
  on routes of two to four hops.
- *Sharp waterfall* (1/dB, as `failover.py` pins and for its reason): a
  digital radio's packet-error edge is a dB or two wide. The default draw
  (0.15-0.6/dB) leaves many links half-working, and on seeds 0-7 then no
  flow under routing adverts alone delivered 90% before its relay died, so
  there was no healing to time. Noise and mobility are still drawn."""

STREAM_START_S = 20.0
FAIL_AT_S = 40.0
"""When the relay dies. Twenty seconds after the stream starts, forty after
power-on: well past a default field's convergence."""
END_S = 100.0
"""A minute after the failure, as in `failover.py`: past the six-OGM
age-out at the default Trickle `i_max` of 2 s with room to steady."""
RATE_HZ = 5.0
HEALTHY_DELIVERY = 0.9
HEALTH_WINDOW_S = 10.0

KEEPALIVE_MS: tuple[int | None, ...] = (None, 1000, 500, 250)
"""The detection settings swept: routing adverts alone, then adverts plus a
keep-alive heartbeat every so many milliseconds on every radio."""
SEEDS = tuple(range(40))

OUTCOMES = (
    "rerouted",
    "not_restored",
    "unhealthy",
    "no_alternative",
    "direct",
    "no_route",
)
MEASURED = ("rerouted", "not_restored")
"""The outcomes a reroute time was looked for on: a healthy flow, crossing a
relay, with somewhere else to go."""


@dataclasses.dataclass(frozen=True)
class FlowPick:
    """The flow measured on one field."""

    src: str
    dst: str
    path: tuple[str, ...]
    """Its route at `FAIL_AT_S` in the traffic-free probe run."""
    bottleneck: float
    """The weakest link on `path`, as noiseless delivery probability."""


@dataclasses.dataclass(frozen=True)
class Failure:
    """One relay failure under one setting, measured and classified."""

    seed: int
    keepalive_ms: int | None
    src: str
    dst: str
    path_before: tuple[str, ...] | None
    """The flow's own route at `FAIL_AT_S` in this run."""
    victim: str | None
    """The relay powered off, or `None` when there was none to kill."""
    outcome: str
    """One of `OUTCOMES` (`classify`)."""
    delivered_before: float
    """Delivery over the `HEALTH_WINDOW_S` before the failure."""
    restored_s: float | None
    """Seconds from the failure to sustained delivery, if it came back."""
    delivered_after: float
    """Delivery from the failure to the end of the run."""
    overhead_fps: float
    """Frames per second per radio before the stream starts."""


def classify(
    path: tuple[str, ...] | None,
    alternative: bool,
    delivered_before: float,
    restored_s: float | None,
) -> str:
    """The one outcome of `OUTCOMES` a failure lands in. Checked from the
    most basic cause up: no route, then going direct, then nowhere to go,
    then unhealthy before, then restored or not."""
    if path is None:
        return "no_route"
    if len(path) < 3:
        return "direct"
    if not alternative:
        return "no_alternative"
    if delivered_before < HEALTHY_DELIVERY:
        return "unhealthy"
    return "rerouted" if restored_s is not None else "not_restored"


def pick_flow(draw: FieldDraw) -> FlowPick | None:
    """The flow to measure on `draw`, or `None` if it has none that fits
    (module docstring, step 1). Ties on the weakest link go to the shorter
    route, then to the first pair in name order."""
    sim = draw.build_simulation()
    sim.run(until_s=FAIL_AT_S)
    best: tuple[tuple[float, int], FlowPick] | None = None
    for src, dst in itertools.permutations(draw.names, 2):
        if draw.delivery_at(src, dst, FAIL_AT_S) >= CONNECTED_DELIVERY:
            continue
        path = sim.route_path(src, dst)
        if path is None or len(path) < 3:
            continue
        if not draw.reaches(src, dst, FAIL_AT_S, without={path[1]}):
            continue
        bottleneck = min(
            draw.delivery_at(a, b, FAIL_AT_S) for a, b in itertools.pairwise(path)
        )
        key = (bottleneck, -len(path))
        if best is None or key > best[0]:
            best = (key, FlowPick(src, dst, path, bottleneck))
    return None if best is None else best[1]


def run_failure(
    draw: FieldDraw, pick: FlowPick, *, keepalive_ms: int | None
) -> Failure:
    """Stream `pick`'s pair on a fresh run of `draw`, kill the relay its
    route crosses at `FAIL_AT_S`, and classify what happened."""
    sim = draw.build_simulation(keepalive_ms=keepalive_ms)
    flow = sim.stream(
        pick.src,
        pick.dst,
        rate_hz=RATE_HZ,
        start_s=STREAM_START_S,
        duration_s=END_S - STREAM_START_S,
    )
    sim.run(until_s=STREAM_START_S)
    overhead_fps = sum(sim.tx_frames(n) for n in sim.node_names) / (
        len(sim.node_names) * STREAM_START_S
    )
    sim.run(until_s=FAIL_AT_S)
    path = sim.route_path(pick.src, pick.dst)
    delivered_before = flow.delivery_ratio(FAIL_AT_S - HEALTH_WINDOW_S, FAIL_AT_S)
    victim = path[1] if path is not None and len(path) >= 3 else None
    alternative = False
    if victim is not None:
        alternative = draw.reaches(pick.src, pick.dst, FAIL_AT_S, without={victim})
        sim.fail_node(victim, at_s=FAIL_AT_S)
    sim.run(until_s=END_S)
    restored_s = flow.restored_after(FAIL_AT_S) if victim is not None else None
    return Failure(
        seed=draw.seed,
        keepalive_ms=keepalive_ms,
        src=pick.src,
        dst=pick.dst,
        path_before=path,
        victim=victim,
        outcome=classify(path, alternative, delivered_before or 0.0, restored_s),
        delivered_before=delivered_before or 0.0,
        restored_s=restored_s,
        delivered_after=flow.delivery_ratio(FAIL_AT_S, END_S) or 0.0,
        overhead_fps=overhead_fps,
    )


@dataclasses.dataclass(frozen=True)
class Setting:
    """Every failure under one keep-alive setting."""

    keepalive_ms: int | None
    failures: tuple[Failure, ...]

    @property
    def counts(self) -> dict[str, int]:
        """How many failures landed in each of `OUTCOMES`."""
        return {o: sum(f.outcome == o for f in self.failures) for o in OUTCOMES}

    @property
    def measured(self) -> int:
        """Failures a reroute time was looked for on (`MEASURED`)."""
        return sum(f.outcome in MEASURED for f in self.failures)

    @property
    def restored_s(self) -> list[float]:
        """Every reroute time that came back, in seed order."""
        return [
            f.restored_s
            for f in self.failures
            if f.outcome == "rerouted" and f.restored_s is not None
        ]

    @property
    def _censored_s(self) -> list[float]:
        return [
            f.restored_s if f.restored_s is not None else math.inf
            for f in self.failures
            if f.outcome in MEASURED
        ]

    @property
    def median_s(self) -> float | None:
        """Median time to reroute over the measured failures, a not-restored
        one counting as `math.inf` (censored at the window). `math.inf` when
        the median itself never healed; `None` when nothing was measured."""
        times = self._censored_s
        return statistics.median(times) if times else None

    @property
    def worst_s(self) -> float | None:
        """Slowest measured failure: `math.inf` if any never healed."""
        times = self._censored_s
        return max(times) if times else None

    @property
    def overhead_fps(self) -> float:
        """Mean control frames per radio per second across the fields."""
        return statistics.mean(f.overhead_fps for f in self.failures)


def summarise(failures: Sequence[Failure]) -> list[Setting]:
    """`failures` grouped by keep-alive setting, in the order each setting
    first appears."""
    order = list(dict.fromkeys(f.keepalive_ms for f in failures))
    return [
        Setting(ka, tuple(f for f in failures if f.keepalive_ms == ka)) for ka in order
    ]


def pair(settings: Sequence[Setting]) -> list[Setting]:
    """`settings` cut down to the fields measured under every one of them,
    so each statistic is over the same flows on the same fields."""
    common = set.intersection(
        *({f.seed for f in s.failures if f.outcome in MEASURED} for s in settings)
    )
    return [
        Setting(s.keepalive_ms, tuple(f for f in s.failures if f.seed in common))
        for s in settings
    ]


def run_sweep(
    seeds: Sequence[int] = SEEDS,
    settings: Sequence[int | None] = KEEPALIVE_MS,
) -> tuple[list[Failure], list[int]]:
    """Every seed's flow failed under every setting. Returns the failures
    and the seeds whose field had no flow to measure."""
    failures: list[Failure] = []
    skipped: list[int] = []
    for seed in seeds:
        draw = draw_field(seed, RANGES)
        pick = pick_flow(draw)
        if pick is None:
            skipped.append(seed)
            continue
        failures.extend(run_failure(draw, pick, keepalive_ms=ka) for ka in settings)
    return failures, skipped


def _label(keepalive_ms: int | None) -> str:
    return "adverts only" if keepalive_ms is None else f"+ keep-alive {keepalive_ms} ms"


def _fmt(value: float | None) -> str:
    if value is None:
        return "—"
    return f"> {END_S - FAIL_AT_S:.0f}" if math.isinf(value) else f"{value:.1f}"


def _cell(value: float | None) -> float | str | None:
    """A time as a table cell: JSON has no infinity."""
    return (
        None if value is None else _fmt(value) if math.isinf(value) else round(value, 1)
    )


def _finite(value: float | None) -> float | None:
    return None if value is None or math.isinf(value) else value


def print_summary(failures: Sequence[Failure], skipped: Sequence[int]) -> None:
    settings = summarise(failures)
    paired = pair(settings)
    print("Reroute sweep — the relay a flow crosses, powered off at t = 40 s")
    if skipped:
        print(f"  fields with no multi-hop flow to measure: seeds {list(skipped)}")
    print("  every failure, by outcome")
    print("  detection              frames/s/radio  " + "  ".join(OUTCOMES))
    for st in settings:
        c = st.counts
        print(
            f"  {_label(st.keepalive_ms):<22} {st.overhead_fps:>14.2f}  "
            + "  ".join(f"{c[o]:>{len(o)}}" for o in OUTCOMES)
        )
    print(f"  on the {len(paired[0].failures)} fields measured under every setting")
    print("  detection              rerouted  not restored  median s  worst s")
    for st in paired:
        c = st.counts
        print(
            f"  {_label(st.keepalive_ms):<22} {c['rerouted']:>8} {c['not_restored']:>13}"
            f" {_fmt(st.median_s):>9} {_fmt(st.worst_s):>8}"
        )


def showcase(failures: Sequence[Failure], *, seeds: int) -> Showcase:
    """The results-page entry: reroute time against control traffic, on the
    fields measured under every setting."""
    settings = summarise(failures)
    paired = pair(settings)
    fields = len(paired[0].failures)
    plain = next(st for st in paired if st.keepalive_ms is None)
    every = next(st for st in settings if st.keepalive_ms is None)
    with_ka = [st for st in paired if st.keepalive_ms is not None]
    fastest = min(
        with_ka, key=lambda st: (st.median_s is None, st.median_s), default=plain
    )
    cost = fastest.overhead_fps / plain.overhead_fps - 1 if plain.overhead_fps else 0.0
    return Showcase(
        slug="reroute-sweep",
        title="Kill a relay, on many different fields",
        category="resilience",
        scenario="sim/scenarios/reroute_sweep.py",
        question=(
            "When the relay my traffic crosses dies, how long until it flows again, "
            "on any field rather than one grid?"
        ),
        headlines=[
            Headline(
                f"{_fmt(plain.median_s)} s",
                "median time to reroute",
                f"routing adverts alone, on {fields} fields",
            ),
            Headline(
                f"{_fmt(fastest.median_s)} s",
                "median with keep-alives",
                f"{fastest.keepalive_ms} ms heartbeat, +{cost * 100:.0f}% control traffic",
            ),
            Headline(
                f"{every.counts['unhealthy']} of {len(every.failures)}",
                "flows under 90% before any failure",
                "multi-hop flows on drawn fields, routing adverts alone",
            ),
        ],
        summary=(
            f"Each of {seeds} seeds draws a different field: 6 to 24 radios over 0.8 to 1.5 km, "
            "some moving, on a drawn 14 to 18 dBm radio channel. The scenario finds the strongest "
            "flow that has to cross a relay and could route around it, streams it, and powers that "
            f"relay off. On the {fields} fields where that could be timed under every setting, "
            f"routing adverts alone took a median {_fmt(plain.median_s)} s to heal, and keep-alive "
            f"heartbeats every {fastest.keepalive_ms} ms took {_fmt(fastest.median_s)} s. Many "
            "flows could not be timed at all, because they were already losing more than a tenth "
            "of their packets before anything failed."
        ),
        method=(
            "Each radio runs the real wayfinder router inside a discrete-event simulation, on one "
            "uncontended shared channel with free-space path loss and per-frame fading. Fields "
            "come from wayfinder_sim.randomise with a weaker radio (14 to 18 dBm) over a wider "
            "square (0.8 to 1.5 km) than its defaults, so flows have relays to lose, and a sharp "
            "1/dB waterfall. The flow is picked from a traffic-free run at 40 s: a pair out of "
            "direct range, routed over a relay, still connected on the noiseless map without it, "
            "strongest weakest link first. Each run kills the relay its own flow crosses at 40 s. "
            "Time to reroute is from the power-off until 95% of packets arrive over 2 s; a flow "
            "that never steadies counts as slower than the 60 s window. The headline numbers use "
            "only the fields where every setting's flow was routed over a relay, had a way "
            "around it, and delivered 90% in the 10 s before."
        ),
        charts=[
            Chart(
                title="Every timed failure, by detection setting",
                x_label="control frames / s / radio",
                y_label="time to reroute (s)",
                series=[
                    Series(
                        _label(st.keepalive_ms),
                        [st.overhead_fps] * len(st.restored_s),
                        list(st.restored_s),
                        kind="scatter",
                    )
                    for st in paired
                ],
                caption=(
                    "One point per field that healed, on the fields timed under every setting. "
                    "Failures that never steadied are not plotted; the table counts them."
                ),
            ),
            Chart(
                title="Median reroute vs. what it costs",
                x_label="control frames / s / radio",
                y_label="median time to reroute (s)",
                series=[
                    Series(
                        "median",
                        [st.overhead_fps for st in paired],
                        [_finite(st.median_s) for st in paired],
                        kind="line",
                    )
                ],
            ),
        ],
        table=[
            [
                "detection",
                "frames/s/radio",
                "rerouted",
                "not restored",
                "median reroute (s)",
                "worst reroute (s)",
                "excluded (all fields)",
            ]
        ]
        + [
            [
                _label(st.keepalive_ms),
                round(st.overhead_fps, 2),
                st.counts["rerouted"],
                st.counts["not_restored"],
                _cell(st.median_s),
                _cell(st.worst_s),
                len(full.failures) - full.measured,
            ]
            for st, full in zip(paired, settings)
        ],
        params={
            "seeds": seeds,
            "paired_fields": fields,
            "stream_rate_hz": RATE_HZ,
            "fail_at_s": FAIL_AT_S,
            "end_s": END_S,
            "healthy_delivery": HEALTHY_DELIVERY,
            "keepalive_ms": [k for k in KEEPALIVE_MS if k is not None],
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=len(SEEDS))
    parser.add_argument(
        "--export", type=Path, help="write showcase JSON into this directory"
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    failures, skipped = run_sweep(seeds=range(args.seeds))
    print_summary(failures, skipped)
    for f in failures:
        print(
            f"  seed {f.seed:>2} {_label(f.keepalive_ms):<22} {f.outcome:<14}"
            f" victim {f.victim or '—':<4} before {f.delivered_before:.2f}"
            f" restored {_fmt(f.restored_s):>5} after {f.delivered_after:.2f}"
        )
    if args.export:
        path = write_showcase(
            showcase(failures, seeds=args.seeds - len(skipped)), args.export
        )
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
