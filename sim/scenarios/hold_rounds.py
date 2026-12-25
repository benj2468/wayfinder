"""PROTOTYPE, not for merging: loops and working routes under each `WF_HOLD`
rule, on `mobility_sweep`'s fields. `WF_HOLD=1 uv run --group sim python
sim/scenarios/hold_rounds.py loops|reroute OUT.jsonl FIRST LAST OFFSET JOBS`."""

# ruff: noqa
import functools
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import mobility_sweep as m
import reroute_sweep as r
from wayfinder_sim.randomise import draw_field
from wayfinder_sim.sweep import run_over

SHAPES = [(f, s) for f in ("default", "deep") for s in (0.0, 20.0)]


def loops(item, offset):
    (field, speed), seed = item
    try:
        draw = m.draw_at_speed(seed, speed, field=field)
    except ValueError:
        return None
    run = m.run_field(
        draw, (200, 2000), speed_m_s=speed, field=field, mac_seed=seed + offset
    )
    return [
        dict(
            field=field,
            speed=speed,
            seed=seed,
            offset=offset,
            states=dict(run.states),
            fps=run.frames_per_radio_s,
        )
    ]


def watch(sim, flow):
    """Note, as each packet reaches a relay, whether that relay's own next hop
    is the radio it came from: "back" (two radios naming each other), "none"
    (no route) or "on". Read before the relay handles the packet."""
    seen, heard = {}, flow.record_heard

    def record_heard(seq, node):
        heard(seq, node)
        if node != flow.dest:
            hop = sim.next_hop(node, flow.dest)
            back = hop is not None and hop == flow.last_hop(seq).sender
            seen.setdefault(seq, []).append(
                "back" if back else "none" if hop is None else "on"
            )

    flow.record_heard = record_heard
    return seen


def met(flow, seen, start_s, end_s):
    """`drop:<why>` for each packet dropped at a relay, by what that relay's
    next hop was, and `back:<fate>` for each that ever met "back"."""
    out = Counter()
    for seq, _ in flow._window(start_s, end_s):
        fate, at = flow.fate(seq), seen.get(seq, [])
        if fate == "dropped_at_relay":
            out["drop:" + at[-1]] += 1
        if "back" in at:
            out["back:" + fate] += 1
    return out


def reroute(seed, offset, picks):
    """One failure, on the flow `picks` names for the seed, so that every
    rule is judged on the same flow and the same dead relay."""
    draw = draw_field(seed, r.RANGES)
    if (seed, offset) not in picks:
        return None
    src, dst, victim = picks[seed, offset]
    rows = []
    for ka in (None, 1000):
        sim = draw.build_simulation(keepalive_ms=ka, mac_seed=seed + offset)
        flow = sim.stream(src, dst, rate_hz=5, start_s=20, duration_s=50)
        seen = watch(sim, flow)
        sim.fail_node(victim, at_s=40)
        sim.run(until_s=71, sample_interval_ms=1000)
        rows.append(
            dict(
                seed=seed,
                offset=offset,
                ka=ka,
                before=dict(flow.fates(30, 40)),
                after=dict(flow.fates(40, 70)),
                met=dict(met(flow, seen, 40, 70)),
            )
        )
    return rows


def flows(item, offset):
    """Eight random pairs on one deep field, 2 packets/s each for 60 s."""
    speed, seed = item
    try:
        draw = m.draw_at_speed(seed, speed, field="deep")
    except ValueError:
        return None
    rng = random.Random(seed)
    sim = draw.build_simulation(trickle_ms=(200, 2000), mac_seed=seed + offset)
    fs = [
        sim.stream(
            *rng.sample(list(draw.names), 2), rate_hz=2, start_s=20, duration_s=60
        )
        for _ in range(8)
    ]
    seen = [watch(sim, f) for f in fs]
    sim.run(until_s=82, sample_interval_ms=1000)
    fates, back = Counter(), Counter()
    for f, at in zip(fs, seen):
        fates.update(f.fates(20, 80))
        back.update(met(f, at, 20, 80))
    tx = sum(sim.tx_frames(n) for n in draw.names)
    return [
        dict(
            seed=seed,
            offset=offset,
            speed=speed,
            tx=tx,
            fates=dict(fates),
            met=dict(back),
        )
    ]


def pick(seed, offset):
    try:
        draw = draw_field(seed, r.RANGES)
    except ValueError:
        return None
    p = r.pick_flow(draw, mac_seed=seed + offset)
    return p and [(seed, offset, p.src, p.dst, p.path[1])]


if __name__ == "__main__":
    what, out, first, last, offset, jobs = sys.argv[1:]
    seeds, offset, jobs = range(int(first), int(last)), int(offset), int(jobs)
    t = time.time()
    if what == "loops":
        items = [(shape, s) for s in seeds for shape in SHAPES]
        rows, _ = run_over(functools.partial(loops, offset=offset), items, jobs=jobs)
    elif what == "flows":
        items = [(speed, s) for s in seeds for speed in (0.0, 20.0)]
        rows, _ = run_over(functools.partial(flows, offset=offset), items, jobs=jobs)
    elif what == "pick":
        rows, _ = run_over(functools.partial(pick, offset=offset), seeds, jobs=jobs)
    else:
        picks = {
            (s, o): (a, b, v)
            for line in open(f"{Path(out).parent}/picks.jsonl")
            for s, o, a, b, v in [json.loads(line)]
        }
        rows, _ = run_over(
            functools.partial(reroute, offset=offset, picks=picks), seeds, jobs=jobs
        )
    with open(out, "a") as f:
        f.writelines(json.dumps(x) + "\n" for x in rows)
    print(what, len(rows), "rows", round(time.time() - t), "s")
