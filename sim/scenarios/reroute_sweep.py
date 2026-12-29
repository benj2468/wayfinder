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
   to the start of the first clean 2 s (`RESTORE_WINDOW_S` with 95% of
   packets arriving), the same measure as `failover.py`. That says when
   delivery first came back, not that it stayed: on a grid it stays, on a
   drawn field about half the flows go lossy again. So each reroute also
   records its delivery from the end of that window to `END_S`
   (`Failure.held_after`), and every summary counts the reroutes that held
   `HEALTHY_DELIVERY` afterwards (`Setting.held`) beside the time.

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

**A seed also draws the radios' Trickle jitter** (`mac_seed`), so the seeds
sample many OGM schedules rather than one, and `--mac-offset N` draws other
jitter for the same fields. The dice matter here: re-rolling only the jitter,
or only the channel, changes which flow `pick_flow` finds strongest on about
two fields in three, and moves the medians by seconds.

The figures below are over four draws of the jitter (`--mac-offset` 0, 1000,
5000, 9000) on seeds 0-39, on `main` at 91a4a946 (seed 31 has no flow to
measure). `sim/README.sim.md`, "A seed picks the OGM schedule too", has the
medians, on an older `main`, and the channel control.

Many flows are `unhealthy`: 9-15 of 39 deliver under 90% before anything
fails (12-13 with adverts alone), although the picked route's weakest
noiseless link is about 0.95 or better on 37 of them (seed 28: 0.92; seed 1:
0.49 to 0.69). Noiseless is the catch: the channel's per-frame noise takes a link
at 0.96 down to about 0.8 at its worst (`frame_delivery`). Each run traces every
packet (`Flow.fate`) and charges each one lost in that window to one of
`LOSS_CAUSES` (`Failure.lost_before`). With adverts alone, the 160-192 packets
lost went: 100-119 to fading on strong links, 55-77 on marginal links (under
0.95 noiseless), and 5 in one loop (seed 1). Keep-alives do not change the
marginal share: against adverts alone it moves by -0.3 [-0.7, +0.1],
-0.1 [-0.4, +0.2] and +0.1 [-0.3, +0.5] packets a flow at 1000, 500 and
250 ms (95% bootstrap over fields). On `main` at dca87e0 it had risen.

Many reroutes do not hold either: 147 of 433 deliver under 90% after their
first clean 2 s. Each rerouted failure also charges the packets lost from the
end of that window to `END_S` (`Failure.lost_after`), with one more cause,
frames still sent to the dead relay (no setting loses any), and works out what
the best route around the victim would have delivered in that time
(`Failure.attainable`). **On 86 of the 147, no route delivers 90%**
(59% [37%, 78%]), so no route choice could be expected to hold
them. Over all 147 the best route delivers 6 points more than the flow got
[5, 7]. The pricing is checked against the packets counted: the routes the
flows really used, priced the same way (`Failure.used`), come to 81.2% where
80.8% was delivered on the 147, and 95.4% where 95.7% was on the 286 that held.

An earlier version judged the field by its best detour's weakest noiseless
link, called 0.95 strong, and so blamed route selection for about half of these
reroutes. It left out both the noise and the loss each extra hop adds. Why the
router falls short of the best route is not settled here (wf-tq5p).

The keep-alive headline is `HEADLINE_KEEPALIVE_MS`, named before the sweep
ran, never the setting that happened to win. One run of the sweep (15-20
fields measured under every setting) does not resolve whether that setting
beats adverts alone, nor the ranking between the three keep-alive settings.

Overhead is every frame sent per radio per second before the stream starts,
as in `failover.py`.

Run: `uv run --group sim python sim/scenarios/reroute_sweep.py [--seeds N]
[--mac-offset N] [--jobs N] [--export DIR]`
"""

from __future__ import annotations

import dataclasses
import functools
import itertools
import math
import statistics
from collections.abc import Callable, Collection, Iterable, Sequence
from typing import Protocol

import wayfinder_py as wf
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.randomise import (
    CONNECTED_DELIVERY,
    FieldDraw,
    FieldRanges,
    draw_field,
)
from wayfinder_sim.scenario import MacSeed
from wayfinder_sim.showcase import Chart, Headline, Series, Showcase, write_showcase
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.traffic import Flow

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
RESTORE_WINDOW_S = 2.0
"""The window `Flow.restored_after` must see 95% delivered over."""
HEALTHY_DELIVERY = 0.9
HEALTH_WINDOW_S = 10.0
ATTAINABLE_STEP_S = 5.0
"""How often `attainable_delivery` looks at where the radios are."""
ROUTE_STEP_MS = 500
"""How often the flow's live route is read after the failure."""

KEEPALIVE_MS: tuple[int | None, ...] = (None, 1000, 500, 250)
"""The detection settings swept: routing adverts alone, then adverts plus a
keep-alive heartbeat every so many milliseconds on every radio."""
HEADLINE_KEEPALIVE_MS = 1000
"""The keep-alive setting the showcase headlines, fixed in advance: the
cheapest of `KEEPALIVE_MS`. The table shows every setting."""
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


LOSS_CAUSES: tuple[str, ...] = (
    "looped",
    "marginal_link",
    "faded_link",
    "dropped_at_relay",
    "not_sent",
    "to_dead_relay",
)
"""Why a packet sent before the failure was lost (`loss_causes`):

- `looped`: it went round a routing loop until its TTL ran out.
- `marginal_link`: lost on the air over a link whose noiseless delivery is
  under `STRONG_LINK_DELIVERY`, which the route had moved onto.
- `faded_link`: lost on the air over a link at `STRONG_LINK_DELIVERY` or
  better: the per-frame fading the channel draws.
- `dropped_at_relay`: a relay received it and never sent it on.
- `not_sent`: it never left its source.
- `to_dead_relay`: lost on the air in a frame addressed to the relay the
  sweep powered off, after it died: the route went (or went back) to a
  radio that is no longer there."""
STRONG_LINK_DELIVERY = 0.95
"""The noiseless delivery from which a link counts as strong. Fading still
loses frames on one: with the sweep's 1/dB waterfall and up to 4 dB of
jitter, a link at 0.96 noiseless delivers about 0.8 of its frames."""


class LinkMap(Protocol):
    """What `loss_causes` reads of a field: its noiseless link map."""

    def delivery_at(self, a: str, b: str, t_s: float) -> float: ...


def loss_causes(
    flow: Flow,
    field: LinkMap,
    start_s: float,
    end_s: float,
    *,
    dead: Collection[str] = (),
) -> dict[str, int]:
    """How many packets `flow` sent in `[start_s, end_s]` and lost went to
    each of `LOSS_CAUSES`, every cause a key. A loss on the air in a frame
    addressed to a radio in `dead` is `to_dead_relay`; `dead` must name only
    radios that were off for the whole window. Any other loss on the air is
    charged by the noiseless delivery of the link it was lost on at that
    moment; a frame addressed to no radio of the field counts as marginal,
    since no link on the map could carry it."""
    counts = dict.fromkeys(LOSS_CAUSES, 0)
    for seq, sent_s in flow.sent:
        if sent_s < start_s or sent_s > end_s:
            continue
        fate = flow.fate(seq)
        if fate == "delivered":
            continue
        if fate == "lost_on_air":
            hop = flow.last_hop(seq)
            assert hop is not None
            if hop.to in dead:
                counts["to_dead_relay"] += 1
                continue
            delivery = (
                0.0
                if hop.to is None
                else field.delivery_at(hop.sender, hop.to, hop.t_s)
            )
            fate = "faded_link" if delivery >= STRONG_LINK_DELIVERY else "marginal_link"
        counts[fate] += 1
    return counts


_JITTER_Z = tuple(statistics.NormalDist().inv_cdf((i + 0.5) / 40) for i in range(40))
"""Forty equally likely per-frame deviations, in standard deviations."""


def frame_delivery(draw: FieldDraw, a: str, b: str, t_s: float) -> float:
    """The share of frames the link between `a` and `b` delivers at `t_s`,
    with the channel's per-frame noise averaged over. `FieldDraw.delivery_at`
    leaves that noise out, so on a sharp waterfall it reads a good link too
    high."""
    radio = draw.radio
    assert isinstance(radio, FreeSpacePathLoss), "RANGES draws no fading"
    at_a, at_b = (draw.mobilities[draw.names.index(n)].position(t_s) for n in (a, b))
    mean_dbm = radio.mean_rssi_dbm(at_a.distance_to(at_b))
    return statistics.fmean(
        radio.delivery_probability(mean_dbm + z * radio.noise_sigma_db)
        for z in _JITTER_Z
    )


def route_delivery(
    draw: FieldDraw, path: Sequence[str] | None, t_s: float, *, dead: str
) -> float:
    """What the route `path` would deliver at `t_s`, priced as
    `attainable_delivery` prices the best one. `0.0` for a broken or looping
    route (`None`) and for one through the `dead` radio."""
    if path is None or dead in path:
        return 0.0
    return math.prod(
        frame_delivery(draw, a, b, t_s) for a, b in itertools.pairwise(path)
    )


def best_route_delivery(
    names: Sequence[str], delivers: Callable[[str, str], float], src: str, dst: str
) -> float:
    """What the route from `src` to `dst` through `names` that delivers most
    would deliver, with a link from `a` to `b` delivering `delivers(a, b)` of
    its frames and nothing on the data path sending a lost one again. `0.0`
    when there is no route."""
    best = {src: 1.0}
    done: set[str] = set()
    while open_ := [(p, n) for n, p in best.items() if n not in done]:
        delivered, u = max(open_)
        if u == dst:
            return delivered
        done.add(u)
        for v in names:
            if v not in done:
                p = delivered * delivers(u, v)
                if p > best.get(v, 0.0):
                    best[v] = p
    return 0.0


def attainable_delivery(
    draw: FieldDraw, src: str, dst: str, start_s: float, *, without: Collection[str]
) -> float:
    """What a flow from `src` to `dst` would deliver from `start_s` to `END_S`
    if it always took the best route through any radios but `without`: the mean
    of `best_route_delivery` over `frame_delivery`, read every
    `ATTAINABLE_STEP_S` because radios move. No route choice can be
    expected to beat it."""
    names = [n for n in draw.names if n not in without]
    steps = max(1, math.ceil((END_S - start_s) / ATTAINABLE_STEP_S))
    return statistics.fmean(
        best_route_delivery(
            names,
            functools.partial(
                frame_delivery, draw, t_s=start_s + i * ATTAINABLE_STEP_S
            ),
            src,
            dst,
        )
        for i in range(steps)
    )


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
    held_after: float | None
    """Delivery from the end of the restoration window to `END_S`: whether
    the reroute stayed. `None` unless the outcome is `rerouted`."""
    overhead_fps: float
    """Frames per second per radio before the stream starts."""
    lost_before: dict[str, int]
    """The packets lost over the `HEALTH_WINDOW_S` before the failure, by
    `LOSS_CAUSES`."""
    lost_after: dict[str, int]
    """The packets lost from the end of the restoration window to `END_S`,
    by `LOSS_CAUSES`: why a reroute did or did not hold. All zero unless the
    outcome is `rerouted`."""
    attainable: float | None
    """What the best route around `victim` would have delivered over the window
    `held_after` covers (`attainable_delivery`): under `HEALTHY_DELIVERY`, no
    route could be expected to hold. `None` unless the outcome is `rerouted`."""
    used: float | None
    """What the routes the flow used over that window would deliver, priced
    the same way (`route_delivery`, every `ROUTE_STEP_MS`). It should come out
    at `held_after`, which checks the pricing. `None` when `attainable` is."""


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


def pick_flow(draw: FieldDraw, *, mac_seed: MacSeed = None) -> FlowPick | None:
    """The flow to measure on `draw`, or `None` if it has none that fits
    (module docstring, step 1). Ties on the weakest link go to the shorter
    route, then to the first pair in name order. `mac_seed` draws the probe
    run's OGM schedule (`FieldDraw.build_simulation`)."""
    sim = draw.build_simulation(mac_seed=mac_seed)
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
    draw: FieldDraw,
    pick: FlowPick,
    *,
    keepalive_ms: int | None,
    mac_seed: MacSeed = None,
) -> Failure:
    """Stream `pick`'s pair on a fresh run of `draw`, kill the relay its
    route crosses at `FAIL_AT_S`, and classify what happened. `mac_seed`
    draws the run's OGM schedule (`FieldDraw.build_simulation`)."""
    sim = draw.build_simulation(keepalive_ms=keepalive_ms, mac_seed=mac_seed)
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
    lost_before = loss_causes(flow, draw, FAIL_AT_S - HEALTH_WINDOW_S, FAIL_AT_S)
    victim = path[1] if path is not None and len(path) >= 3 else None
    alternative = False
    if victim is not None:
        alternative = draw.reaches(pick.src, pick.dst, FAIL_AT_S, without={victim})
        sim.fail_node(victim, at_s=FAIL_AT_S)
    sim.record("route", lambda s: s.route_path(pick.src, pick.dst))
    routes = sim.run(until_s=END_S, sample_interval_ms=ROUTE_STEP_MS)
    restored_s = (
        flow.restored_after(FAIL_AT_S, window_s=RESTORE_WINDOW_S)
        if victim is not None
        else None
    )
    outcome = classify(path, alternative, delivered_before or 0.0, restored_s)
    held_after = None
    attainable = None
    used = None
    lost_after = dict.fromkeys(LOSS_CAUSES, 0)
    if outcome == "rerouted" and restored_s is not None and victim is not None:
        held_from = FAIL_AT_S + restored_s + RESTORE_WINDOW_S
        held_after = flow.delivery_ratio(held_from, END_S) or 0.0
        lost_after = loss_causes(flow, draw, held_from, END_S, dead={victim})
        attainable = attainable_delivery(
            draw, pick.src, pick.dst, held_from, without={victim}
        )
        used = statistics.fmean(
            route_delivery(draw, route, t_s, dead=victim)
            for t_s, route in zip(routes.times_s, routes.column("route"))
            if t_s >= held_from
        )
    return Failure(
        seed=draw.seed,
        keepalive_ms=keepalive_ms,
        src=pick.src,
        dst=pick.dst,
        path_before=path,
        victim=victim,
        outcome=outcome,
        delivered_before=delivered_before or 0.0,
        restored_s=restored_s,
        delivered_after=flow.delivery_ratio(FAIL_AT_S, END_S) or 0.0,
        held_after=held_after,
        overhead_fps=overhead_fps,
        lost_before=lost_before,
        lost_after=lost_after,
        attainable=attainable,
        used=used,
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
    def held(self) -> int:
        """Reroutes whose delivery afterwards stayed at `HEALTHY_DELIVERY`
        or better (`Failure.held_after`)."""
        return len(self.held_failures)

    @property
    def lost_before(self) -> dict[str, int]:
        """Packets lost before the failure across every field, by
        `LOSS_CAUSES`."""
        return {
            c: sum(f.lost_before.get(c, 0) for f in self.failures) for c in LOSS_CAUSES
        }

    @property
    def held_failures(self) -> list[Failure]:
        """The reroutes that went on to deliver `HEALTHY_DELIVERY`."""
        return [
            f
            for f in self.failures
            if f.outcome == "rerouted" and (f.held_after or 0.0) >= HEALTHY_DELIVERY
        ]

    @property
    def unheld_failures(self) -> list[Failure]:
        """The reroutes whose delivery afterwards fell under
        `HEALTHY_DELIVERY`."""
        return [
            f
            for f in self.failures
            if f.outcome == "rerouted"
            and f.held_after is not None
            and f.held_after < HEALTHY_DELIVERY
        ]

    @property
    def lost_after(self) -> dict[str, int]:
        """Packets lost after the restoration window of each reroute that did
        not hold, across every field, by `LOSS_CAUSES`. A held reroute's few
        losses are left out: they are not why reroutes fail to hold."""
        return {
            c: sum(f.lost_after.get(c, 0) for f in self.unheld_failures)
            for c in LOSS_CAUSES
        }

    @property
    def unheld(self) -> int:
        """Reroutes whose delivery afterwards fell under `HEALTHY_DELIVERY`."""
        return len(self.unheld_failures)

    @property
    def unheld_beyond_the_field(self) -> int:
        """Reroutes that did not hold where no route could have: the best one
        delivers under `HEALTHY_DELIVERY` (`Failure.attainable`)."""
        return sum(
            f.attainable is not None and f.attainable < HEALTHY_DELIVERY
            for f in self.unheld_failures
        )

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
    def overhead_fps(self) -> float | None:
        """Mean control frames per radio per second across the fields, or
        `None` when there are none."""
        if not self.failures:
            return None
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
    so each statistic is over the same flows on the same fields. Each
    setting comes back with no failures when no field qualifies."""
    if not settings:
        return []
    common = set.intersection(
        *({f.seed for f in s.failures if f.outcome in MEASURED} for s in settings)
    )
    return [
        Setting(s.keepalive_ms, tuple(f for f in s.failures if f.seed in common))
        for s in settings
    ]


def _run_seed(
    seed: int, settings: Sequence[int | None], mac_offset: int
) -> list[Failure] | None:
    draw = draw_field(seed, RANGES)
    mac_seed = seed + mac_offset
    pick = pick_flow(draw, mac_seed=mac_seed)
    if pick is None:
        return None
    return [
        run_failure(draw, pick, keepalive_ms=ka, mac_seed=mac_seed) for ka in settings
    ]


def run_sweep(
    seeds: Sequence[int] = SEEDS,
    settings: Sequence[int | None] = KEEPALIVE_MS,
    *,
    mac_offset: int = 0,
    jobs: int = 1,
) -> tuple[list[Failure], list[int]]:
    """Every seed's flow failed under every setting, each seed on OGM jitter
    of its own (`mac_seed = seed + mac_offset`): another `mac_offset` is
    another draw of the jitter over the same fields. Returns the failures
    and the seeds whose field had no flow to measure."""
    run = functools.partial(_run_seed, settings=settings, mac_offset=mac_offset)
    return run_over(run, seeds, jobs=jobs)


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


def _fps(value: float | None) -> str:
    return "—" if value is None else f"{value:.2f}"


def _mean(shares: Iterable[float | None]) -> str:
    """The mean of the shares that were measured."""
    known = [s for s in shares if s is not None]
    return f"{statistics.fmean(known):.1%}" if known else "—"


def _causes(lost: dict[str, int]) -> str:
    """Where packets lost before the failure went, as shares of them."""
    total = sum(lost.values())
    if not total:
        return "no packets were lost before the failure"
    share = {c: round(100 * n / total) for c, n in lost.items()}
    return (
        f"of {total} packets lost before the failure, {share['marginal_link']}% on "
        f"marginal links, {share['faded_link']}% to fading on strong links, "
        f"{share['looped']}% in routing loops"
    )


def _after_causes(lost: dict[str, int]) -> str:
    """Where packets lost after the reroutes that did not hold went, as
    shares of them."""
    total = sum(lost.values())
    if not total:
        return "no packets were lost after the reroutes that did not hold"
    share = {c: round(100 * n / total) for c, n in lost.items()}
    return (
        f"of {total} packets lost afterwards, {share['marginal_link']}% on "
        f"marginal links, {share['faded_link']}% to fading on strong links, "
        f"{share['to_dead_relay']}% to the dead relay, {share['looped']}% in "
        "routing loops"
    )


def _find(settings: Sequence[Setting], keepalive_ms: int | None) -> Setting:
    """The setting for `keepalive_ms`, or an empty one if it was not run."""
    return next(
        (st for st in settings if st.keepalive_ms == keepalive_ms),
        Setting(keepalive_ms, ()),
    )


def print_summary(failures: Sequence[Failure], skipped: Sequence[int]) -> None:
    settings = summarise(failures)
    paired = pair(settings)
    print("Reroute sweep — the relay a flow crosses, powered off at t = 40 s")
    if skipped:
        print(f"  fields with no multi-hop flow to measure: seeds {list(skipped)}")
    if not settings:
        print("  no field had a flow to measure")
        return
    print("  every failure, by outcome")
    print("  detection              frames/s/radio  " + "  ".join(OUTCOMES))
    for st in settings:
        c = st.counts
        print(
            f"  {_label(st.keepalive_ms):<22} {_fps(st.overhead_fps):>14}  "
            + "  ".join(f"{c[o]:>{len(o)}}" for o in OUTCOMES)
        )
    print(f"  on the {len(paired[0].failures)} fields measured under every setting")
    print(
        "  time to the first clean 2 s after the failure; 'held' = rerouted and"
        f" then delivered {HEALTHY_DELIVERY:.0%} to the end"
    )
    print("  detection              rerouted  held  not restored  median s  worst s")
    for st in paired:
        c = st.counts
        print(
            f"  {_label(st.keepalive_ms):<22} {c['rerouted']:>8} {st.held:>5}"
            f" {c['not_restored']:>13} {_fmt(st.median_s):>9} {_fmt(st.worst_s):>8}"
        )
    print(
        f"  packets lost in the {HEALTH_WINDOW_S:.0f} s before the failure, every field"
    )
    print("  detection              " + "  ".join(LOSS_CAUSES))
    for st in settings:
        lost = st.lost_before
        print(
            f"  {_label(st.keepalive_ms):<22} "
            + "  ".join(f"{lost[c]:>{len(c)}}" for c in LOSS_CAUSES)
        )
    print(
        "  packets lost after the clean 2 s of each reroute that did not hold,"
        f" every field; 'no route holds' = the best route delivers under"
        f" {HEALTHY_DELIVERY:.0%}"
    )
    print(
        "  detection              not held  no route holds  delivered  best route  "
        + "  ".join(LOSS_CAUSES)
    )
    for st in settings:
        lost = st.lost_after
        print(
            f"  {_label(st.keepalive_ms):<22} {st.unheld:>8}"
            f" {st.unheld_beyond_the_field:>15}"
            f" {_mean(f.held_after for f in st.unheld_failures):>10}"
            f" {_mean(f.attainable for f in st.unheld_failures):>11}  "
            + "  ".join(f"{lost[c]:>{len(c)}}" for c in LOSS_CAUSES)
        )
    print(
        "  a check on 'best route': the routes the flows used, priced the same way,"
        " beside the packets counted"
    )
    print("  detection              not held: delivered  used  held: delivered  used")
    for st in settings:
        print(
            f"  {_label(st.keepalive_ms):<22}"
            f" {_mean(f.held_after for f in st.unheld_failures):>19}"
            f" {_mean(f.used for f in st.unheld_failures):>5}"
            f" {_mean(f.held_after for f in st.held_failures):>16}"
            f" {_mean(f.used for f in st.held_failures):>5}"
        )


def showcase(failures: Sequence[Failure], *, seeds: int) -> Showcase:
    """The results-page entry: reroute time against control traffic, on the
    fields measured under every setting."""
    settings = summarise(failures)
    paired = pair(settings)
    fields = len(paired[0].failures) if paired else 0
    plain = _find(paired, None)
    every = _find(settings, None)
    named = _find(paired, HEADLINE_KEEPALIVE_MS)
    cost = (
        f", +{named.overhead_fps / plain.overhead_fps * 100 - 100:.0f}% control traffic"
        if named.overhead_fps is not None and plain.overhead_fps
        else ""
    )
    return Showcase(
        slug="reroute-sweep",
        title="Kill a relay, on many different fields",
        category="resilience",
        scenario="sim/scenarios/reroute_sweep.py",
        question=(
            "When the relay my traffic crosses dies, how long until packets get "
            "through cleanly again, and does it stay that way, on any field rather "
            "than one grid?"
        ),
        headlines=[
            Headline(
                f"{_fmt(plain.median_s)} s",
                "median to the first clean 2 s",
                f"routing adverts alone, on {fields} fields; "
                f"{plain.held} of {plain.counts['rerouted']} reroutes then held 90%",
            ),
            Headline(
                f"{_fmt(named.median_s)} s",
                "median with keep-alives",
                f"{HEADLINE_KEEPALIVE_MS} ms heartbeat{cost}; "
                f"{named.held} of {named.counts['rerouted']} reroutes then held 90%",
            ),
            Headline(
                f"{every.counts['unhealthy']} of {len(every.failures)}",
                "flows measured under 90% before any failure",
                f"routing adverts alone; {_causes(every.lost_before)}",
            ),
        ],
        summary=(
            f"Median reroute on {fields} fields: {_fmt(plain.median_s)} s with adverts "
            f"alone, {_fmt(named.median_s)} s with {HEADLINE_KEEPALIVE_MS} ms keep-alives; "
            f"{plain.held}/{plain.counts['rerouted']} and "
            f"{named.held}/{named.counts['rerouted']} then held 90%. The tail is not capped; "
            "that gap and the keep-alive ranking are unresolved."
        ),
        method=(
            f"Each of {seeds} seeds draws a different field: 6 to 24 radios over 0.8 to 1.5 km, "
            "some moving, on a drawn 14 to 18 dBm radio channel. The scenario finds the strongest "
            "flow that has to cross a relay and could route around it, streams it, and powers that "
            "relay off. The headline times are when packets first got through again, not that "
            "they kept doing so. Keep-alives every "
            f"{HEADLINE_KEEPALIVE_MS} ms are the cheapest setting, named in advance. Some "
            "reroutes take tens of seconds, and the ranking between the 1000, 500 and 250 ms "
            "settings is unresolved on this many fields; the table shows all three. Re-rolling only "
            "the radios' random advert timing, or only the channel's fading, moves these "
            "medians by seconds. Many flows "
            "could not be timed at all, because they were already losing more than a tenth of "
            "their packets before anything failed. Tracing each lost packet says where: to "
            "fading on strong links, or on weak links the route had moved onto. "
            f"Under adverts alone, {_causes(every.lost_before)}. "
            f"Where a reroute did not hold, {_after_causes(every.lost_after)}. "
            f"On {every.unheld_beyond_the_field} of the {every.unheld} that did not "
            "hold, no route around the dead relay delivers 90%. "
            "Each radio runs the real wayfinder router inside a discrete-event simulation, on one "
            "uncontended shared channel with free-space path loss and per-frame fading. Fields "
            "come from wayfinder_sim.randomise with a weaker radio (14 to 18 dBm) over a wider "
            "square (0.8 to 1.5 km) than its defaults, so flows have relays to lose, and a sharp "
            "1/dB waterfall. The flow is picked from a traffic-free run at 40 s: a pair out of "
            "direct range, routed over a relay, still connected on the noiseless map without it, "
            "strongest weakest link first. Each run kills the relay its own flow crosses at 40 s, "
            "which on a few fields is a different relay under different settings. "
            "Time to reroute is from the power-off to the start of the first 2 s in which 95% of "
            "packets arrive; a flow that never gets there counts as slower than the 60 s window. "
            "A reroute held if delivery from the end of that 2 s to the end of the run was 90% "
            "or better. The headline numbers use "
            "only the fields where every setting's flow was routed over a relay, had a way "
            "around it, and delivered 90% in the 10 s before."
        ),
        charts=[
            Chart(
                title="Every timed failure, by detection setting",
                x_label="control frames / s / radio",
                y_label="time to the first clean 2 s (s)",
                series=[
                    Series(
                        _label(st.keepalive_ms),
                        [st.overhead_fps or 0.0] * len(st.restored_s),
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
                y_label="median time to the first clean 2 s (s)",
                series=[
                    Series(
                        "median",
                        [st.overhead_fps or 0.0 for st in paired],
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
                "held 90% after",
                "not restored",
                "median reroute (s)",
                "worst reroute (s)",
                "excluded (all fields)",
            ]
        ]
        + [
            [
                _label(st.keepalive_ms),
                None if st.overhead_fps is None else round(st.overhead_fps, 2),
                st.counts["rerouted"],
                st.held,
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
            "headline_keepalive_ms": HEADLINE_KEEPALIVE_MS,
            "restore_window_s": RESTORE_WINDOW_S,
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    args = arguments(__doc__, seeds=len(SEEDS)).parse_args(argv)
    wf.init_tracing()

    failures, skipped = run_sweep(
        seeds=range(args.seeds), mac_offset=args.mac_offset, jobs=args.jobs
    )
    print_summary(failures, skipped)
    for f in failures:
        print(
            f"  seed {f.seed:>2} {_label(f.keepalive_ms):<22} {f.outcome:<14}"
            f" victim {f.victim or '—':<4} before {f.delivered_before:.2f}"
            f" restored {_fmt(f.restored_s):>5} after {f.delivered_after:.2f}"
            f" held {'—' if f.held_after is None else f'{f.held_after:.2f}'}"
        )
    if args.export and failures:
        path = write_showcase(
            showcase(failures, seeds=args.seeds - len(skipped)), args.export
        )
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
