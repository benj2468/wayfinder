"""Failover scenario: kill the relay that is carrying traffic, and measure how
long the mesh takes to heal.

Topology — twelve radios on a 3x4 field grid, one shared channel::

    hq ---- n01 ---- n02 ---- n03
     |        |        |        |
    n10 ---- n11 ---- n12 ---- n13
     |        |        |        |
    n20 ---- n21 ---- n22 ---- team

Every node hears every other through `FreeSpacePathLoss`: adjacent nodes
(450 m) well, diagonals (~640 m) marginally, anything further barely or not at
all. So the corner-to-corner path from the field team to HQ is several hops,
and there is always more than one way through. That redundancy is what
"self-healing" claims to use; the scenario measures how quickly it actually
does.

**The experiment.** The team streams ten packets a second to HQ. Partway
through, the relay carrying that stream is powered off. Later it is powered
back on — and it *reboots*, coming back with an empty router that has to
relearn the mesh. Three numbers come out of one run:

- **time to reroute**: from the power-off until delivery is *sustained*
  again (95% of packets over a 2 s window, `Flow.restored_after`) — what a
  user of the link experiences as the outage. Not the first packet through:
  one packet slipping across a path that is still settling is not traffic
  flowing;
- **packets lost** from the power-off to that point;
- **time to rejoin**: from the power-on until the rebooted relay has
  relearned a route to HQ.

All three are read off delivered traffic (`Simulation.stream`) and the
routers' own tables, never inferred from a schedule.

**The trade-off.** Nothing in BATMAN detects a dead neighbour directly. While
another path still delivers, the dead one is passed over once it has missed
two rounds that the other delivered (design 34). With no other path to compare
with, it goes only when it ages out. Both are counted in OGMs, and how often
they arrive is the Trickle schedule's `i_max`. A faster schedule heals faster
and costs more airtime on every node, all the time, failure or not. The
sweep runs the same failure across a range of `i_max` and plots recovery time
against control-plane overhead, which is the curve an operator picks a point
on — and the reason a duty-cycle-limited LoRa segment heals slower than a
Wi-Fi one.

The second half of the sweep is the cheaper answer. Keep-alive heartbeats
(`Node.tx_keepalive_interval_ms`) are tiny, single-hop and never re-flooded,
and a neighbour that misses three of them has its paths zeroed at once
(`MAX_MISSED_KEEPALIVES`) rather than after six missed OGMs
(`MAX_MISSED_OGMS`). Plotted on the same cost axis, they buy a short worst
case for far less airtime than a faster OGM schedule does.

Run: `uv run --group sim python sim/scenarios/failover.py [--export DIR]`
"""

from __future__ import annotations

import argparse
import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import wayfinder_py as wf
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.showcase import (
    Chart,
    Headline,
    Marker,
    Route,
    Series,
    Setup,
    SetupNode,
    Showcase,
    downsample,
    spread,
    write_showcase,
)
from wayfinder_sim.topology import shared_lan
from wayfinder_sim.traffic import Flow

ROWS, COLS = 3, 4
SPACING_M = 450.0
HQ = "hq"
TEAM = "team"
RATE_HZ = 10.0
DEFAULT_TRICKLE = (200, 2000)
TX_POWER_DBM = 24.0
MAX_RANGE_M = 700.0
DELIVERY_STEEPNESS = 1.0
"""A digital radio's packet-error waterfall is a dB or two wide. The model's
default (0.3/dB, ~10 dB wide) is tuned for studies that want a gradual
fade; here it would drop ~8% of frames on every in-range diagonal hop, and
with no link-layer retransmission a three-hop stream would lose a fifth of
its packets before anything failed — measuring the radio, not the healing."""

STREAM_START_S = 20.0
FAIL_AT_S = 60.0
RECOVER_AT_S = 120.0
DURATION_S = 180.0

SWEEP_I_MAX_MS = (500, 1000, 2000, 4000, 8000)
SWEEP_KEEPALIVE_MS = (2000, 1000, 500, 250)
SWEEP_SEEDS = tuple(range(10))
TIMING = "arrival"
"""When a node puts a frame on the air (design 50): it forwards a frame the
moment it receives it, after its radio's transmit delay. The grid stands for
no particular radio, so its links keep `Link`'s 10 ms default, the same value
the sandbox preset names (`SANDBOX_TX_DELAY_MS`)."""

SHOWCASE_SEED = 37
"""The seed of the single run the results page draws (`run_failover`'s).

It is the run whose victim is n12, on team-n12-n01-hq, which is the relay and
path the published sandbox scenario kills on its own seed (`SANDBOX_SEED`):
the page's "Kill a relay" preset is that document, so the lab's story and the
sandbox's are one. Seed 37's reroute (1.8 s) is the default setting's median over
seeds 0-159. Every headline and the summary are the sweep's, over every seed
(the default setting's failures reboot their relay, for the rejoin time); only
the setup drawing and the first two charts are this run's."""

SANDBOX_SEED = 1
"""The seed the published sandbox scenario runs on, which is not the lab's.
The sandbox draws its own random numbers, so the lab's seed carries nothing
across: on some seeds the sandbox's stream never uses n12 and the kill is a
bystander. Seed 1 is the one the sandbox's own engine tests pin the story to
(`libs/wayfinder-sandbox/tests/presets.rs`, `kill_a_relay`): the stream goes
team-n12-n01-hq, loses packets at the kill and recovers. The
page's "Kill a relay" preset is this same scenario
(`test_sandbox_presets.py`)."""
SANDBOX_BITRATE_BPS = 10e6
"""The sandbox always contends a medium, where the lab's link has no airtime;
10 Mb/s keeps collisions from swamping the grid (`sandbox_scenario`)."""
SANDBOX_CAPTURE_DB = 6.0
"""How much stronger a frame must be to survive a collision in the sandbox's
medium: the `Medium`'s own default, which the lab never reaches."""
SANDBOX_TX_DELAY_MS = 10.0
"""The most a sandbox radio waits before sending a frame (design 50 §3.2): the
sandbox's default, named so the page's preset does not lean on it. The lab's
grid stands for no particular radio; 10 ms is a de-synchronising value
borrowed from BLE's `advDelay`."""


def node_name(row: int, col: int) -> str:
    """Grid position to node name; the two corners carry the story's roles."""
    if (row, col) == (0, 0):
        return HQ
    if (row, col) == (ROWS - 1, COLS - 1):
        return TEAM
    return f"n{row}{col}"


def build_simulation(
    seed: int = 0,
    trickle: tuple[int, int] = DEFAULT_TRICKLE,
    keepalive_ms: int | None = None,
    timing: str = TIMING,
) -> Simulation:
    """The field grid on one shared radio channel, optionally with every node
    sending keep-alive heartbeats every `keepalive_ms`. `timing` is
    `Simulation`'s; another scenario that borrows the grid names its own until
    it moves to arrival timing (design 50 §4)."""
    nodes = [
        Node(
            node_name(r, c),
            mobility=Static(Vec3(c * SPACING_M, r * SPACING_M, 2.0)),
            trickle=trickle,
            tx_keepalive_interval_ms=keepalive_ms,
        )
        for r in range(ROWS)
        for c in range(COLS)
    ]
    return Simulation(
        nodes,
        shared_lan([n.name for n in nodes], build_radio()),
        seed=seed,
        timing=timing,
    )


def build_radio() -> FreeSpacePathLoss:
    """The one channel every pair of grid nodes shares."""
    return FreeSpacePathLoss(
        tx_power_dbm=TX_POWER_DBM,
        max_range_m=MAX_RANGE_M,
        delivery_steepness=DELIVERY_STEEPNESS,
    )


def sandbox_scenario(victim: str, seed: int = SANDBOX_SEED) -> dict[str, Any]:
    """The lab's failover run as a browser-sandbox scenario (design 42 §3.3):
    the same grid, radio, schedule and stream, with `victim` powered off at
    `FAIL_AT_S` and rebooted at `RECOVER_AT_S`.

    One difference, because the formats differ: the lab's link has no
    airtime, and the sandbox always contends a medium. It gets
    `SANDBOX_BITRATE_BPS`, fast enough that collisions do not swamp the
    story. And it runs on `SANDBOX_SEED`, not the lab's seed: the sandbox draws
    its own random numbers, so the lab's seed would name a different run, one
    where the stream may not cross `victim` at all."""
    radio = build_radio()
    assert radio.max_range_m is not None
    return {
        "schema": 1,
        "seed": seed,
        "duration_s": DURATION_S,
        "radio": {
            "tx_power_dbm": radio.tx_power_dbm,
            "max_range_m": radio.max_range_m,
            "freq_hz": radio.freq_hz,
            "bitrate_bps": SANDBOX_BITRATE_BPS,
            "capture_db": SANDBOX_CAPTURE_DB,
            "noise_sigma_db": radio.noise_sigma_db,
            "delivery_steepness": radio.delivery_steepness,
            "tx_delay_ms": SANDBOX_TX_DELAY_MS,
        },
        "router": {"trickle_ms": list(DEFAULT_TRICKLE), "keepalive_ms": None},
        # Row 0 at y = 0 and rows growing downward: the sandbox's plane is
        # drawn as the page draws it, HQ top-left as in the module docstring.
        "nodes": [
            {"name": node_name(r, c), "x": c * SPACING_M, "y": r * SPACING_M}
            for r in range(ROWS)
            for c in range(COLS)
        ],
        "jammers": [],
        "streams": [
            {"src": TEAM, "dst": HQ, "rate_hz": RATE_HZ, "start_s": STREAM_START_S}
        ],
        "events": [
            {"at_s": FAIL_AT_S, "kill": victim},
            {"at_s": RECOVER_AT_S, "revive": victim},
        ],
    }


@dataclass(frozen=True)
class FailoverRun:
    """One failure, measured."""

    trickle: tuple[int, int]
    keepalive_ms: int | None
    seed: int
    victim: str
    path_before: tuple[str, ...] | None
    path_after: tuple[str, ...] | None
    recovered_s: float | None
    lost: int
    rejoin_s: float | None
    overhead_fps: float
    """Frames per second per node before the stream starts — the steady-state
    control-plane cost of this schedule, with no data in it."""
    flow: Flow
    times_s: list[float]
    hops: list[int | None]
    victim_reachable: list[bool]


def run_failover(
    seed: int = SHOWCASE_SEED,
    trickle: tuple[int, int] = DEFAULT_TRICKLE,
    *,
    keepalive_ms: int | None = None,
    fail_at_s: float = FAIL_AT_S,
    recover_at_s: float | None = RECOVER_AT_S,
    duration_s: float = DURATION_S,
) -> FailoverRun:
    """Converge, stream team→HQ, kill the first relay on the stream's path,
    reboot it later, and measure."""
    sim = build_simulation(seed, trickle, keepalive_ms)
    flow = sim.stream(
        TEAM, HQ, rate_hz=RATE_HZ, start_s=STREAM_START_S, duration_s=duration_s
    )
    sim.record("path", _live_path)

    sim.run(until_s=STREAM_START_S)
    overhead_fps = sum(sim.tx_frames(n) for n in sim.node_names) / (
        len(sim.node_names) * STREAM_START_S
    )
    sim.run(until_s=fail_at_s)
    path_before = sim.route_path(TEAM, HQ)
    if path_before is None or len(path_before) < 3:
        raise RuntimeError(
            f"no multi-hop route to fail before t={fail_at_s}s: {path_before}"
        )
    victim = path_before[1]

    sim.fail_node(victim, at_s=fail_at_s, recover_s=recover_at_s)
    # Rejoined = the rebooted relay has learned its own way back to HQ. Asked
    # of the relay rather than of HQ, because HQ can keep a stale record of a
    # dead neighbour for a while; the relay reboots empty, so its table
    # cannot claim anything it has not relearned.
    sim.record(
        "victim_reachable", lambda s: s.is_up(victim) and s.has_route(victim, HQ)
    )
    rec = sim.run(until_s=duration_s)

    restored_s = flow.restored_after(fail_at_s)
    lost = sum(
        1
        for seq, t in flow.sent
        if fail_at_s <= t < fail_at_s + (restored_s if restored_s is not None else 1e18)
        and seq not in flow.received
    )
    paths = rec.column("path")
    path_after = None
    if restored_s is not None:
        # The path in use once healed, read a few seconds after delivery was
        # restored so it is the settled one rather than the first to answer.
        settle_s = fail_at_s + restored_s + 3.0
        path_after = next(
            (p for t, p in zip(rec.times_s, paths) if t >= settle_s and p is not None),
            None,
        )

    rejoin_s = None
    if recover_at_s is not None:
        for t, ok in zip(rec.times_s, rec.column("victim_reachable")):
            if t >= recover_at_s and ok:
                rejoin_s = t - recover_at_s
                break

    return FailoverRun(
        trickle=trickle,
        keepalive_ms=keepalive_ms,
        seed=seed,
        victim=victim,
        path_before=path_before,
        path_after=path_after,
        recovered_s=restored_s,
        lost=lost,
        rejoin_s=rejoin_s,
        overhead_fps=overhead_fps,
        flow=flow,
        times_s=list(rec.times_s),
        hops=[_hops(p) for p in paths],
        victim_reachable=[
            bool(v) if v is not None else False for v in rec.column("victim_reachable")
        ],
    )


def _live_path(sim: Simulation) -> tuple[str, ...] | None:
    """The team→HQ path, or `None` if any node on it is powered off.

    `route_path` walks each hop's own table, and a dead relay's table is
    frozen as it was when it died — still pointing onward. A path through it
    resolves on paper and carries nothing, so it counts as broken here.
    """
    path = sim.route_path(TEAM, HQ)
    if path is None or not all(sim.is_up(n) for n in path):
        return None
    return path


def _hops(path: tuple[str, ...] | None) -> int | None:
    return None if path is None else len(path) - 1


def delivery_timeline(
    flow: Flow, bin_s: float = 1.0
) -> tuple[list[float], list[float | None]]:
    """Per-bin delivery ratio of `flow`, binned on send time."""
    if not flow.sent:
        return [], []
    end = flow.sent[-1][1]
    xs: list[float] = []
    ys: list[float | None] = []
    t = flow.sent[0][1]
    while t <= end:
        xs.append(round(t + bin_s / 2, 3))
        ys.append(flow.delivery_ratio(t, t + bin_s - 1e-9))
        t += bin_s
    return xs, ys


@dataclass(frozen=True)
class SweepPoint:
    """Every seed's failure under one detection setting."""

    family: str
    """`"ogm"` (OGM schedule varied, no keep-alive) or `"keepalive"` (the
    default OGM schedule plus a heartbeat)."""
    setting_ms: int
    runs: tuple[FailoverRun, ...]

    @property
    def overhead_fps(self) -> float:
        return statistics.mean(r.overhead_fps for r in self.runs)

    @property
    def recoveries_s(self) -> list[float]:
        # Every run must heal inside its window: one that did not has no
        # recovery time to report, and quietly dropping it (or calling it
        # infinite) would misstate the worst case. Lengthen the window instead.
        missing = [r.seed for r in self.runs if r.recovered_s is None]
        if missing:
            raise RuntimeError(
                f"{self.family} {self.setting_ms} ms: seeds {missing} never restored delivery"
            )
        return [r.recovered_s for r in self.runs if r.recovered_s is not None]

    @property
    def median_s(self) -> float:
        return statistics.median(self.recoveries_s)

    @property
    def worst_s(self) -> float:
        return max(self.recoveries_s)

    @property
    def rejoins_s(self) -> list[float]:
        """Each run's time to rejoin, for a point whose runs reboot the relay.
        A reboot that never rejoined fails loudly, as a missing recovery does."""
        missing = [r.seed for r in self.runs if r.rejoin_s is None]
        if missing:
            raise RuntimeError(
                f"{self.family} {self.setting_ms} ms: seeds {missing} never rejoined"
            )
        return [r.rejoin_s for r in self.runs if r.rejoin_s is not None]

    @property
    def median_lost(self) -> float:
        return statistics.median(r.lost for r in self.runs)


def run_sweep(seeds: Sequence[int] = SWEEP_SEEDS) -> list[SweepPoint]:
    """The same failure under two ways of detecting it: a faster OGM schedule
    (i_min = i_max/10), or the default schedule plus keep-alive heartbeats."""
    points = []
    for i_max in SWEEP_I_MAX_MS:
        trickle = (max(50, i_max // 10), i_max)
        # A slow schedule converges and heals slowly; give it room in
        # proportion, so the window never truncates a recovery.
        scale = max(1.0, i_max / 2000)
        # The default setting's failures also reboot the relay, so the page's
        # rejoin time is a median over seeds rather than the drawn run's.
        reboot = i_max == DEFAULT_TRICKLE[1]
        runs = tuple(
            run_failover(
                seed,
                trickle,
                fail_at_s=FAIL_AT_S * scale,
                recover_at_s=RECOVER_AT_S if reboot else None,
                duration_s=DURATION_S if reboot else FAIL_AT_S * scale + 60 * scale,
            )
            for seed in seeds
        )
        points.append(SweepPoint("ogm", i_max, runs))
    for keepalive_ms in SWEEP_KEEPALIVE_MS:
        runs = tuple(
            run_failover(
                seed,
                DEFAULT_TRICKLE,
                keepalive_ms=keepalive_ms,
                recover_at_s=None,
                duration_s=FAIL_AT_S + 60,
            )
            for seed in seeds
        )
        points.append(SweepPoint("keepalive", keepalive_ms, runs))
    return points


def print_summary(run: FailoverRun, sweep: Sequence[SweepPoint]) -> None:
    print("Failover — one relay powered off mid-stream, then rebooted")
    print(f"  path before : {' → '.join(run.path_before or ())}")
    print(
        f"  victim      : {run.victim} (off at {FAIL_AT_S:.0f}s, on at {RECOVER_AT_S:.0f}s)"
    )
    print(f"  path after  : {' → '.join(run.path_after or ()) or 'none'}")
    print(f"  rerouted in : {_fmt_s(run.recovered_s)}, {run.lost} packets lost")
    print(f"  rejoined in : {_fmt_s(run.rejoin_s)} after reboot")
    print()
    print("  detection                  frames/s/node   median   worst   median lost")
    for p in sweep:
        print(
            f"  {_label(p):<26} {p.overhead_fps:>13.2f} {p.median_s:>7.1f}s {p.worst_s:>6.1f}s"
            f" {p.median_lost:>12.0f}"
        )


def _label(point: SweepPoint) -> str:
    if point.family == "ogm":
        return f"OGM every {point.setting_ms / 1000:g} s"
    return f"+ keep-alive {point.setting_ms} ms"


def _fmt_s(value: float | None) -> str:
    return "never" if value is None else f"{value:.1f} s"


def grid_setup(
    caption: str, extra: Sequence[SetupNode] = (), routes: Sequence[Route] = ()
) -> Setup:
    """The field grid as a setup diagram: every radio at its real position,
    linked to the neighbours it hears well (the 450 m grid lines). `extra`
    replaces a grid node of the same name (to give it a role) or adds one."""
    grid = {HQ: SetupNode(HQ, 0.0, 0.0, role="hq", label="HQ")}
    for r in range(ROWS):
        for c in range(COLS):
            name = node_name(r, c)
            # Row 0 on top, as in the module docstring.
            grid.setdefault(name, SetupNode(name, c * SPACING_M, -r * SPACING_M))
    grid[TEAM].role, grid[TEAM].label = "team", "team"
    for node in extra:
        grid[node.name] = node
    links = [
        (node_name(r, c), node_name(r + dr, c + dc))
        for r in range(ROWS)
        for c in range(COLS)
        for dr, dc in ((0, 1), (1, 0))
        if r + dr < ROWS and c + dc < COLS
    ]
    return Setup(
        caption=caption, nodes=list(grid.values()), links=links, routes=list(routes)
    )


def _grid_node(name: str, role: str, label: str) -> SetupNode:
    """Grid node `name` at its real position, given a role in the story."""
    r, c = next(
        (r, c) for r in range(ROWS) for c in range(COLS) if node_name(r, c) == name
    )
    return SetupNode(name, c * SPACING_M, -r * SPACING_M, role=role, label=label)


def showcase(run: FailoverRun, sweep: Sequence[SweepPoint]) -> Showcase:
    """The results-page entry for this scenario."""
    xs, ys = delivery_timeline(run.flow)
    hop_x, hop_y = downsample(run.times_s, run.hops)
    ogm = [p for p in sweep if p.family == "ogm"]
    ka = [p for p in sweep if p.family == "keepalive"]
    default = next(p for p in ogm if p.setting_ms == DEFAULT_TRICKLE[1])
    best_ka = min(ka, key=lambda p: (p.worst_s, p.overhead_fps))
    markers = [
        Marker(FAIL_AT_S, f"{run.victim} powered off"),
        Marker(RECOVER_AT_S, f"{run.victim} reboots"),
    ]
    return Showcase(
        slug="failover",
        title="Kill a relay, watch it heal",
        category="resilience",
        scenario="sim/scenarios/failover.py",
        question="When the radio carrying my traffic dies, how long until traffic flows again?",
        setup=grid_setup(
            f"{run.victim} carries the team's stream to HQ, then is powered off.",
            [_grid_node(run.victim, role="target", label=f"{run.victim} (killed)")],
            [
                r
                for r in (
                    Route("before", list(run.path_before or ()), style="before"),
                    Route("after", list(run.path_after or ()), style="after"),
                )
                if r.nodes
            ],
        ),
        headlines=[
            Headline(
                f"{default.median_s:.1f} s",
                "median time to reroute",
                f"worst {default.worst_s:.1f} s over {len(default.runs)} failures, default settings",
            ),
            Headline(
                f"{best_ka.worst_s:.1f} s",
                "worst case with keep-alives",
                f"{best_ka.setting_ms} ms heartbeat, "
                f"+{(best_ka.overhead_fps / default.overhead_fps - 1) * 100:.0f}% control traffic",
            ),
            Headline(
                f"{statistics.median(default.rejoins_s):.2f} s",
                "to rejoin after a reboot",
                f"median over {len(default.runs)} reboots ({spread(default.rejoins_s, '.2f')} s); "
                "the relay comes back with an empty routing table",
            ),
        ],
        summary=(
            f"Kill the relay carrying the stream and the mesh reroutes by itself in "
            f"{default.median_s:.1f} s (median). Keep-alive heartbeats every {best_ka.setting_ms} ms cut the "
            f"worst case from {default.worst_s:.1f} s to {best_ka.worst_s:.1f} s."
        ),
        method=(
            "How long healing takes is a design choice. With routing adverts alone, a dead relay is "
            "noticed only after six adverts go missing, so the worst case grows with the advert "
            "interval; keep-alive heartbeats catch it after three misses for a fraction of the airtime. "
            "Each node runs the real wayfinder router, compiled from this repository, inside a "
            "discrete-event simulation. Radios follow free-space path loss with per-frame fading on "
            "one shared channel (24 dBm, 700 m hard range, 450 m grid). A node forwards a frame as "
            "soon as it hears it, after a random radio delay of up to 10 ms. A powered-off node neither "
            "sends nor hears; a reboot gives it a fresh router. Recovery is measured from delivered "
            "packets, not routing tables: it is the time from power-off until delivery is sustained "
            f"again (95% over a 2 s window). Each setting repeats the failure under {len(ogm[0].runs)} random "
            "seeds; overhead is all frames sent per node per second before any data flows."
        ),
        charts=[
            Chart(
                title="Packets delivered, per second",
                x_label="time (s)",
                y_label="delivery ratio",
                series=[Series("team → HQ", xs, ys, kind="step")],
                markers=markers,
                y_range=(0.0, 1.0),
            ),
            Chart(
                title="Hops on the team → HQ path",
                x_label="time (s)",
                y_label="hops",
                series=[Series("path length", hop_x, hop_y, kind="step")],
                markers=markers,
                caption=(
                    "A gap is a moment with no complete path; flicker is near-equal routes trading places."
                ),
            ),
            Chart(
                title="Worst-case recovery vs. what it costs",
                x_label="control frames / s / node",
                y_label="worst time to reroute (s)",
                series=[
                    Series(
                        "faster routing adverts",
                        [p.overhead_fps for p in ogm],
                        [p.worst_s for p in ogm],
                        kind="line",
                    ),
                    Series(
                        "default adverts + keep-alive",
                        [p.overhead_fps for p in ka],
                        [p.worst_s for p in ka],
                        kind="line",
                    ),
                ],
                caption=(
                    f"Lower-left is better. Each point is {len(ogm[0].runs)} failures; keep-alives buy a short "
                    "worst case for far less airtime than speeding up the adverts."
                ),
            ),
            Chart(
                title="Every failure, by detection setting",
                x_label="control frames / s / node",
                y_label="time to reroute (s)",
                series=[
                    Series(
                        "routing adverts only",
                        [p.overhead_fps for p in ogm for _ in p.runs],
                        [r for p in ogm for r in p.recoveries_s],
                        kind="scatter",
                    ),
                    Series(
                        "with keep-alive",
                        [p.overhead_fps for p in ka for _ in p.runs],
                        [r for p in ka for r in p.recoveries_s],
                        kind="scatter",
                    ),
                ],
                caption=(
                    "Fast when another path already looks better, slower when the dead one must "
                    "first miss two rounds that the other path delivers."
                ),
            ),
        ],
        table=[
            [
                "detection",
                "frames/s/node",
                "median reroute (s)",
                "worst reroute (s)",
                "median packets lost",
            ]
        ]
        + [
            [
                _label(p),
                round(p.overhead_fps, 2),
                round(p.median_s, 1),
                round(p.worst_s, 1),
                p.median_lost,
            ]
            for p in sweep
        ],
        sandbox=sandbox_scenario(run.victim),
        params={
            "nodes": ROWS * COLS,
            "grid_spacing_m": SPACING_M,
            "tx_power_dbm": TX_POWER_DBM,
            "max_range_m": MAX_RANGE_M,
            "stream_rate_hz": RATE_HZ,
            "trickle_ms": list(DEFAULT_TRICKLE),
            "sweep_i_max_ms": list(SWEEP_I_MAX_MS),
            "sweep_keepalive_ms": list(SWEEP_KEEPALIVE_MS),
            "seeds": len(SWEEP_SEEDS),
        },
    )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    parser.add_argument(
        "--export", type=Path, help="write showcase JSON into this directory"
    )
    parser.add_argument(
        "--quick", action="store_true", help="three seeds per sweep point"
    )
    args = parser.parse_args(argv)
    wf.init_tracing()

    run = run_failover()
    sweep = run_sweep(seeds=SWEEP_SEEDS[:3] if args.quick else SWEEP_SEEDS)
    print_summary(run, sweep)
    if args.export:
        print(f"wrote {write_showcase(showcase(run, sweep), args.export)}")


if __name__ == "__main__":
    main()
