"""Moving-delivery sweep: how much a router delivers on fields where every radio
moves, and on fields where none does.

`mobility_sweep.py` judges routes against the geometry and sends no traffic.
This counts packets. It exists to compare two builds of the router, because a
change that follows moving links faster usually reads still ones worse
(wf-tq5p): run it with one build and `--save`, then with the other and
`--against`. Both draw the same fields, streams and OGM schedules, and the
change is taken field by field.

**The fields** (`KINDS`) are `FieldRanges`' defaults, with every radio moving
at 10 to 25 m/s or none moving. The deep kinds also take the weakest drawn
radio over the widest squares, as `mobility_sweep.py`'s do.

**The traffic** is `TRAFFIC`: up to eight streams of 2 packets a second from
`START_S`. By then the 16 OGMs a router ranks its neighbours by (design 41)
nearly all come from the settled schedule. Every field runs on an open mesh and
an uncontended medium, for packets sent until a second before `END_S`.

Run (about three minutes on four cores for the default 40 seeds):
`uv run --group sim python sim/scenarios/moving_delivery.py [--seeds N]
[--first-seed N] [--mac-offset N] [--jobs N] [--save FILE] [--against FILE]`
"""

from __future__ import annotations

import dataclasses
import functools
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from random import Random
from statistics import fmean

from wayfinder_sim.randomise import FieldRanges, TrafficRanges, draw_field
from wayfinder_sim.scenario import MacSeed
from wayfinder_sim.sweep import arguments, run_over

_STILL = FieldRanges(mobile_fraction=(0.0, 0.0))
_MOVING = FieldRanges(mobile_fraction=(1.0, 1.0), speed_m_s=(10.0, 25.0))
_deep = functools.partial(
    dataclasses.replace, tx_power_dbm=(14.0, 14.0), side_m=(1200.0, 1500.0)
)
KINDS: dict[str, FieldRanges] = {
    "still": _STILL,
    "deep still": _deep(_STILL),
    "default": FieldRanges(),
    "moving": _MOVING,
    "deep moving": _deep(_MOVING),
}
"""The kinds of field, by name. *default* has up to half its radios moving, at
1 to 15 m/s."""

START_S = 30.0
END_S = 130.0
TRAFFIC = TrafficRanges(streams=(8, 8), rate_hz=(2.0, 2.0), start_s=(START_S, START_S))


@dataclasses.dataclass(frozen=True)
class Outcome:
    """What became of one field's packets."""

    delivered: float
    """Share that arrived, 0 to 1."""
    looped: float
    """Share lost going round a routing loop, 0 to 1."""
    sends: int
    """Data transmissions, over every hop."""


Runs = dict[str, dict[int, Outcome]]
"""Each kind's outcomes, by seed."""


def run_field(
    seed: int, kind: str, end_s: float = END_S, *, mac_seed: MacSeed = None
) -> Outcome:
    """Run `seed`'s field of `kind` to `end_s`, which must be more than a
    second after `START_S`. `mac_seed` draws the run's OGM schedule
    (`FieldDraw.build_simulation`)."""
    sim = draw_field(seed, KINDS[kind], traffic=TRAFFIC).build_simulation(
        mac_seed=mac_seed
    )
    sim.run(until_s=end_s)
    # A packet sent in the last second may still be on its way.
    until_s = end_s - 1.0
    fates = [flow.fates(START_S, until_s) for flow in sim.flows]
    sent = sum(sum(f.values()) for f in fates)
    return Outcome(
        delivered=sum(f["delivered"] for f in fates) / sent,
        looped=sum(f["looped"] for f in fates) / sent,
        sends=sum(
            len(flow.hops(seq))
            for flow in sim.flows
            for seq, t_s in flow.sent
            if t_s <= until_s
        ),
    )


def _run_seed(seed: int, kind: str, mac_offset: int) -> list[tuple[int, Outcome]]:
    return [(seed, run_field(seed, kind, mac_seed=seed + mac_offset))]


def run_sweep(seeds: Sequence[int], *, mac_offset: int = 0, jobs: int = 1) -> Runs:
    """Every seed's field of every kind, each on an OGM schedule of its own
    (`mac_seed = seed + mac_offset`)."""
    return {
        kind: dict(
            run_over(
                functools.partial(_run_seed, kind=kind, mac_offset=mac_offset),
                seeds,
                jobs=jobs,
            )[0]
        )
        for kind in KINDS
    }


def change(
    before: Mapping[int, Outcome], after: Mapping[int, Outcome], share: str
) -> tuple[float, float, float]:
    """How far `after`'s `share` (`"delivered"` or `"looped"`) is above
    `before`'s, in points: the mean over fields, and the ends of its 95%
    bootstrap interval. Raises `ValueError` unless both ran the same fields."""
    if before.keys() != after.keys():
        raise ValueError("the two runs are not over the same fields")
    gains = [
        100.0 * (getattr(after[seed], share) - getattr(before[seed], share))
        for seed in before
    ]
    rng = Random(0)
    means = sorted(fmean(rng.choices(gains, k=len(gains))) for _ in range(4000))
    return fmean(gains), means[100], means[3899]


def save(runs: Runs, path: Path) -> None:
    """Write `runs` to `path` as JSON, for `load`."""
    path.write_text(
        json.dumps(
            {
                kind: {seed: dataclasses.asdict(o) for seed, o in by_seed.items()}
                for kind, by_seed in runs.items()
            }
        )
    )


def load(path: Path) -> Runs:
    """The runs `save` wrote to `path`."""
    return {
        kind: {int(seed): Outcome(**o) for seed, o in by_seed.items()}
        for kind, by_seed in json.loads(path.read_text()).items()
    }


def main() -> None:
    parser = arguments(__doc__, seeds=40, export=False)
    parser.add_argument("--first-seed", type=int, default=0, help="start from this one")
    parser.add_argument("--save", type=Path, help="write the outcomes to this file")
    parser.add_argument(
        "--against", type=Path, help="compare with outcomes saved by another router"
    )
    args = parser.parse_args()
    if args.seeds < 1:
        parser.error("--seeds must be at least 1")
    before = load(args.against) if args.against else None

    seeds = range(args.first_seed, args.first_seed + args.seeds)
    runs = run_sweep(seeds, mac_offset=args.mac_offset, jobs=args.jobs)
    if args.save:
        save(runs, args.save)
    for kind, by_seed in runs.items():
        outcomes = by_seed.values()
        line = (
            f"{kind:<12} delivered {fmean(o.delivered for o in outcomes):6.1%}"
            f"  looped {fmean(o.looped for o in outcomes):.2%}"
            f"  sends {sum(o.sends for o in outcomes)}"
        )
        if before:
            for share in ("delivered", "looped"):
                mean, low, high = change(before[kind], by_seed, share)
                line += f"  {share} {mean:+.2f} [{low:+.2f}, {high:+.2f}]"
        print(line)


if __name__ == "__main__":
    main()
