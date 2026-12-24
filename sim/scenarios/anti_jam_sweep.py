"""Anti-jam sweep: does a jammed mesh get to a clear channel, all of it?
Design 53's measurement.

`jam_detect_sweep.py` showed that a jammed radio can tell. This asks what it
can then do about it with no more than a radio that can change channel. The
difficulty is that the radio that is jammed is the one that cannot hear where
the others go, so each response is judged on the whole mesh ending up on one
channel, and not on any one radio getting away.

**The fields** are `jam_detect_sweep`'s: 6 to 24 static radios, here on a
contended 1 Mbit/s medium with `CHANNELS` separate channels, sending when a
frame arrives rather than on a tick (design 50). Four 5 packet/s streams run
throughout, one of them to the target radio and one from it.

**Attacks** (`ATTACKS`) start at `EVENT_S`, once routes have settled. Jamming
lasts `EVENT_FOR_S`. **Responses** (`ARMS`): `fixed` never moves; `alone` moves
each radio to the next channel on its own alarm; `search` also goes looking when
it finds nobody there; `together` is design 53's rule, `wayfinder_sim.agility`.

**Results.** Seeds 100-139 on each of two draws of the OGM schedule
(`--mac-offset` 0 and 1000); a range is over the two. The rule's timings were
settled on seeds 0-11. Delivery is about 64% with nothing wrong: a mesh has no
link-layer retries here, and these fields are full of marginal links. Read the
rest against that.

These figures were measured with every seed on one OGM schedule (`FIXED_MACS`).
Only `spot`'s `fixed`, `alone` and `together` have been re-measured on drawn
ones, on two draws (`--mac-offset` 0 and 1000, stopping at 90 s): `together`
escapes in all 40 fields on both (6.5 s, worst 7.0 s) and delivers 61.0-61.5%
while the jammer is on, against 36.3-38.2% for staying put and 32.8-33.1% for
`alone`. The other attacks, `search` and everything after the jamming stops
are still to do (wf-zywu).

- *One radio jammed* (`spot`). `together` has every radio on a clear channel
  in all 40 fields, 6.5 s after the jammer starts (worst 7.0 s), and delivers
  61-62% while it is on, against 36-38% for staying put. Moving `alone` is worse
  than not moving (33%): the jammed radio leaves, nobody follows, and it is
  still gone once the jamming is over (35-36% delivered then). `search` brings it
  back in 32 to 33 fields, but only after the jamming stops.
- *Every radio jammed on one channel* (`blanket`). Staying put delivers
  nothing. `together` escapes in all 40 fields (6.5 s, worst 11.5 s) and
  delivers 55%. `alone` does nearly as well here, since every alarm goes
  off at once: 38 to 39 fields, 56%. The others leave radios behind.
- *A jammer that follows*, finding the mesh again every 15 s. Delivery falls to
  37%: each time it comes back costs the mesh about 6 s of its 15. It never
  splits it for good: all 40 fields are whole at the end, the slowest 19 s after
  the jamming stops.
- *Every channel jammed.* Nothing gets through, whatever the radios do. What the
  rule has to do is undo its own scattering afterwards, and staying put is
  better at that by having nothing to undo. With `together` 37 of 40 fields are
  whole again within the 55 s left of the run (median 11-16 s, worst 54 s).
  With `--end-s 260` all 40 are, the slowest 68 s after the jamming stops on one
  draw and 95 s on the other.
- *Nothing wrong, or a radio powers off.* No radio moved with the mesh or went
  searching in any field. A few sent a handful of messages, scouting for
  neighbours lost to fading: about 0.01% of the airtime.

**Not modelled.** Radios that move; a jammer that covers part of the channels or
moves itself; carrier sense, which on a real radio can stop a jammed node from
announcing at all (design 53 §4.7); a captured member that moves the mesh out of
spite. Messages are taken as authentic. A radio in between, jammed enough to lose
some neighbours but not all, raises no alarm of its own and relies on others'.

Run: `uv run python sim/scenarios/anti_jam_sweep.py [--seeds N] [--attack NAME]
[--end-s S] [--mac-offset N] [--jobs N]`. All forty fields take about 26 minutes on four cores.
"""

from __future__ import annotations

import dataclasses
import functools
import statistics
from collections.abc import Sequence
from random import Random

from jam_detect_sweep import RANGES, target_of
from wayfinder_sim.agility import (
    ChannelAgent,
    ChannelPlan,
    ChannelState,
    Phase,
    Policy,
    attach,
)
from wayfinder_sim.forge import LINK_HEADER_LEN
from wayfinder_sim.interference import Band, Jammer
from wayfinder_sim.medium import FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.randomise import ANTENNA_HEIGHT_M, FieldDraw, draw_field
from wayfinder_sim.scenario import MacSeed, Simulation
from wayfinder_sim.sweep import arguments, run_over
from wayfinder_sim.topology import shared_lan
from wayfinder_sim.traffic import Flow

SPAN: Band = (2.400e9, 2.480e9)
CHANNELS = 16
WIDTH_HZ = 2.0e6
"""Sixteen separate 2 MHz channels, 802.15.4's layout at 2.4 GHz."""
MEDIUM = Medium(phy=FixedRate(1_000_000))
"""1 Mbit/s, about what ESP-NOW and Bluetooth radios run at."""
RETUNE_S = 0.005
"""Deaf and mute for this long at each change of channel."""

EVENT_S = 40.0
EVENT_FOR_S = 45.0
END_S = 140.0
"""The jamming (or power-off) starts at `EVENT_S`, when the mesh has settled,
and jamming stops `EVENT_FOR_S` later. The 55 s after it shows whether the
mesh comes back together."""
RATE_HZ = 5.0
SAMPLE_S = 0.5

SPOT_DBM = 5.0
"""`jam_detect_sweep`'s jammer: weaker than the radios, `BESIDE_M` from one of
them, so it drowns that one and perhaps its nearest neighbours."""
BESIDE_M = 5.0
BLANKET_DBM = 40.0
"""Per channel, from the middle of the field: enough to drown every radio."""
FOLLOW_S = 15.0
"""How often the following jammer looks for the mesh and retunes to it."""

ATTACKS = {
    "quiet": "nothing happens",
    "power-off": "one radio powers off",
    "spot": "weak jammer beside one radio, one channel",
    "blanket": "strong jammer over the whole field, one channel",
    "follower": f"the blanket jammer, retuning to the mesh every {FOLLOW_S:.0f} s",
    "full-band": "the blanket jammer on all sixteen channels at once",
}
ARMS = {
    "fixed": None,
    "alone": Policy(announce=False, search=False),
    "search": Policy(announce=False),
    "together": Policy(),
}
"""How the radios respond: never moving; each moving on its own alarm and
nothing else; the same, but searching when it finds nobody; and design 53's
rule."""
COMPARED = {
    "quiet": ("fixed", "together"),
    "power-off": ("fixed", "together"),
    "spot": ("fixed", "alone", "search", "together"),
    "blanket": ("fixed", "alone", "together"),
    "follower": ("fixed", "alone", "together"),
    "full-band": ("fixed", "alone", "search", "together"),
}
"""The responses run under each attack. Those left out could only repeat
another: with no alarm nobody moves alone, and a jammer that silences every
radio at once leaves nobody behind to search for."""
SEEDS = tuple(range(100, 140))
"""Not 0-39: design 53's timings were settled on seeds 0-11."""


@dataclasses.dataclass(frozen=True)
class Run:
    """One field, under one attack, with one response."""

    seed: int
    attack: str
    arm: str
    radios: int
    before: float
    """Share of packets delivered in the 20 s before the event."""
    during: float
    """The same while the event lasts."""
    after: float
    """The same over the last 30 s, half a minute after jamming stops."""
    regrouped_s: float | None
    """Seconds from the event until every radio is on one channel that no
    jammer reaches, and stays so until jamming stops (or the run ends, for an
    attack with no end). `None` if that never happens."""
    gathered_s: float | None
    """Seconds from the jamming stopping until every radio is on one channel
    for the rest of the run, 0 if they already were. `None` if never."""
    moves: int
    """The most times any one radio moved with the mesh."""
    searches: int
    """How many times any radio had to go looking for it, summed."""
    state_airtime: float
    """Channel-state frames' share of the time, over the whole run."""


def plan_for(seed: int) -> ChannelPlan:
    """The field's channel list, its order drawn from the seed."""
    return ChannelPlan.evenly_spaced(SPAN, count=CHANNELS, width_hz=WIDTH_HZ, seed=seed)


def _jammer(name: str, at: Vec3, dbm: float, band: Band, window) -> Jammer:
    return Jammer(
        name,
        mobility=Static(at),
        power_dbm=dbm,
        freq_hz=sum(band) / 2.0,
        active=window,
        band=band,
    )


def _attack(
    sim: Simulation, draw: FieldDraw, plan: ChannelPlan, attack: str
) -> list[Jammer]:
    """Schedule `attack` on `sim`, and return its jammers: a list the
    follower adds to as it goes."""
    jammers: list[Jammer] = []

    def field(jammer: Jammer) -> None:
        jammers.append(jammer)
        sim.add_jammer(jammer)

    target = target_of(draw)
    window = (EVENT_S, EVENT_S + EVENT_FOR_S)
    middle = Vec3(draw.side_m / 2.0, draw.side_m / 2.0, ANTENNA_HEIGHT_M)
    if attack == "power-off":
        sim.fail_node(target, at_s=EVENT_S)
    elif attack == "spot":
        at = sim.position(target)
        beside = Vec3(at.x + BESIDE_M, at.y, ANTENNA_HEIGHT_M)
        field(_jammer("spot", beside, SPOT_DBM, plan.band(0), window))
    elif attack == "blanket":
        field(_jammer("blanket", middle, BLANKET_DBM, plan.band(0), window))
    elif attack == "full-band":
        for e in range(CHANNELS):
            field(_jammer(f"full-{e}", middle, BLANKET_DBM, plan.band(e), window))
    elif attack == "follower":

        def look() -> None:
            now_s = sim.env.now / 1000.0
            if now_s >= window[1]:
                return
            on = [sim.band_of(n, "air") for n in sim.node_names]
            busiest = max(set(on), key=on.count)
            assert busiest is not None
            until_s = min(now_s + FOLLOW_S, window[1])
            name = f"follower-{now_s:.0f}"
            field(_jammer(name, middle, BLANKET_DBM, busiest, (now_s, until_s)))

        sim.every(FOLLOW_S, look, start_s=EVENT_S)
    return jammers


def _streams(sim: Simulation, draw: FieldDraw, end_s: float) -> list[Flow]:
    """Two streams, one to the target radio and one from it, and two between
    other radios. None ends at a radio that powers off in `power-off` unless
    it is the target's."""
    target = target_of(draw)
    rng = Random(f"{draw.seed}:anti-jam-streams")
    others = [n for n in draw.names if n != target]
    pairs = [(rng.choice(others), target), (target, rng.choice(others))]
    pairs += [tuple(rng.sample(others, 2)) for _ in range(2)]
    return [
        sim.stream(a, b, rate_hz=RATE_HZ, start_s=20.0, duration_s=end_s - 22.0)
        for a, b in pairs
    ]


def run_field(
    seed: int,
    attack: str,
    arm: str,
    *,
    end_s: float = END_S,
    mac_seed: MacSeed = None,
) -> Run:
    """Run field `seed` once under `attack` with the radios responding as
    `arm`, until `end_s`. `mac_seed` draws the run's OGM schedule
    (`Simulation`'s parameter of that name)."""
    draw = draw_field(seed, RANGES)
    plan = plan_for(seed)
    (link,) = shared_lan(list(draw.names), draw.radio)
    link.name, link.medium, link.band = "air", MEDIUM, plan.band(0)
    nodes = [Node(n, mobility=m) for n, m in zip(draw.names, draw.mobilities)]
    sim = Simulation(nodes, [link], seed=seed, timing="arrival", mac_seed=mac_seed)
    policy = ARMS[arm]
    agents: dict[str, ChannelAgent] = (
        attach(sim, "air", plan, policy, retune_s=RETUNE_S)
        if policy is not None
        else {}
    )
    jammers = _attack(sim, draw, plan, attack)
    flows = _streams(sim, draw, end_s)
    if attack == "power-off":
        # What the power-off costs the radios that are left.
        flows = flows[2:]
    clear: list[tuple[float, bool, bool]] = []

    def sample(_: Simulation) -> int:
        up = [n for n in draw.names if sim.is_up(n)]
        # A radio scouting for a second still belongs to its own channel.
        homes = {agents[n].epoch if agents else 0 for n in up}
        looking = any(agents[n].phase is Phase.SEARCHING for n in up if agents)
        one = len(homes) == 1 and not looking
        free = one and not any(
            j.is_active(sim.env.now / 1000.0)
            and j.in_band_fraction(plan.band(next(iter(homes)))) > 0.0
            for j in jammers
        )
        clear.append((sim.env.now / 1000.0, one, one and free))
        return 0

    sim.record("sample", sample)
    sim.run(until_s=end_s, sample_interval_ms=round(SAMPLE_S * 1000))

    def share(start_s: float, end_s: float) -> float:
        return statistics.fmean(f.delivery_ratio(start_s, end_s) for f in flows)

    lasts = attack in ("quiet", "power-off")
    until_s = end_s if lasts else EVENT_S + EVENT_FOR_S
    regrouped: float | None = None
    for t_s, _, ok in clear:
        if EVENT_S <= t_s < until_s:
            if not ok:
                regrouped = None
            elif regrouped is None:
                regrouped = t_s - EVENT_S
    stops_s = EVENT_S + EVENT_FOR_S
    apart = [t_s for t_s, one, _ in clear if t_s >= stops_s and not one]
    gathered: float | None = 0.0
    if apart:
        together_s = apart[-1] + SAMPLE_S - stops_s
        gathered = together_s if apart[-1] < clear[-1][0] else None
    return Run(
        seed=seed,
        attack=attack,
        arm=arm,
        radios=len(draw.names),
        before=share(EVENT_S - 18.0, EVENT_S),
        during=share(EVENT_S, EVENT_S + EVENT_FOR_S),
        after=share(end_s - 30.0, end_s - 3.0),
        regrouped_s=regrouped,
        gathered_s=gathered,
        moves=max((a.moves for a in agents.values()), default=0),
        searches=sum(a.searches for a in agents.values()),
        state_airtime=sum(a.sent for a in agents.values())
        * MEDIUM.phy.airtime_s(LINK_HEADER_LEN + len(ChannelState(0).encode()))
        / end_s,
    )


def _run_cell(cell: tuple[str, str, int], end_s: float, mac_offset: int) -> list[Run]:
    attack, arm, seed = cell
    return [run_field(seed, attack, arm, end_s=end_s, mac_seed=seed + mac_offset)]


def run_sweep(
    seeds: Sequence[int] = SEEDS,
    *,
    attacks: Sequence[str] = tuple(COMPARED),
    end_s: float = END_S,
    mac_offset: int = 0,
    jobs: int = 1,
) -> list[Run]:
    """Each of `attacks` with its responses in `COMPARED`, on every field in
    `seeds`, each seed on an OGM schedule of its own (`mac_seed = seed +
    mac_offset`)."""
    runs, _ = run_over(
        functools.partial(_run_cell, end_s=end_s, mac_offset=mac_offset),
        [
            (attack, arm, seed)
            for attack in attacks
            for arm in COMPARED[attack]
            for seed in seeds
        ],
        jobs=jobs,
    )
    return runs


@dataclasses.dataclass(frozen=True)
class Summary:
    """One attack and response, over every field."""

    attack: str
    arm: str
    fields: int
    before: float
    during: float
    after: float
    """Mean shares delivered (`Run`'s fields of the same names)."""
    escaped: int
    """Fields where every radio got to one clear channel while the attack
    lasted, and stayed there (`Run.regrouped_s`)."""
    escape_median_s: float | None
    escape_worst_s: float | None
    gathered: int
    """Fields where every radio ended on one channel (`Run.gathered_s`)."""
    gather_median_s: float | None
    gather_worst_s: float | None
    moved: int
    """Fields where any radio moved with the mesh or went looking for it."""
    state_airtime: float
    """The most any field spent (`Run.state_airtime`)."""


def summarise(runs: Sequence[Run]) -> list[Summary]:
    """`runs` grouped by attack and response, in the order first seen."""
    groups: dict[tuple[str, str], list[Run]] = {}
    for run in runs:
        groups.setdefault((run.attack, run.arm), []).append(run)
    out = []
    for (attack, arm), each in groups.items():
        escaped = [r.regrouped_s for r in each if r.regrouped_s is not None]
        gathered = [r.gathered_s for r in each if r.gathered_s is not None]
        out.append(
            Summary(
                attack=attack,
                arm=arm,
                fields=len(each),
                before=statistics.fmean(r.before for r in each),
                during=statistics.fmean(r.during for r in each),
                after=statistics.fmean(r.after for r in each),
                escaped=len(escaped),
                escape_median_s=statistics.median(escaped) if escaped else None,
                escape_worst_s=max(escaped, default=None),
                gathered=len(gathered),
                gather_median_s=statistics.median(gathered) if gathered else None,
                gather_worst_s=max(gathered, default=None),
                moved=sum(r.moves + r.searches > 0 for r in each),
                state_airtime=max(r.state_airtime for r in each),
            )
        )
    return out


def print_summary(runs: Sequence[Run]) -> None:
    """One line per attack and response."""

    def secs(x: float | None) -> str:
        return "-" if x is None else f"{x:.1f}s"

    print(
        "attack     response  before during  after"
        "   escaped    med  worst  gathered    med  worst  moved airtime"
    )
    for s in summarise(runs):
        print(
            f"{s.attack:<10} {s.arm:<9}"
            f" {100 * s.before:5.1f}% {100 * s.during:5.1f}% {100 * s.after:5.1f}%"
            f"  {s.escaped:>4}/{s.fields:<4}{secs(s.escape_median_s):>6}"
            f" {secs(s.escape_worst_s):>6}"
            f"  {s.gathered:>4}/{s.fields:<4}{secs(s.gather_median_s):>6}"
            f" {secs(s.gather_worst_s):>6}  {s.moved:>4}  {100 * s.state_airtime:.2f}%"
        )


def main() -> None:
    parser = arguments(__doc__, seeds=len(SEEDS), export=False)
    parser.add_argument("--attack", choices=tuple(COMPARED), action="append")
    parser.add_argument("--end-s", type=float, default=END_S)
    args = parser.parse_args()
    print_summary(
        run_sweep(
            range(SEEDS[0], SEEDS[0] + args.seeds),
            attacks=args.attack or tuple(COMPARED),
            end_s=args.end_s,
            mac_offset=args.mac_offset,
            jobs=args.jobs,
        )
    )


if __name__ == "__main__":
    main()
