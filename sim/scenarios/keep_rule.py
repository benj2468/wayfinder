"""Measurement build for design 63, not for merging: which row should a full
routing table drop?

One process runs one rule, chosen by `WF_KEEP_RULE`, with `WF_SLOTS` rows per
table (`libs/batman/src/keep_rule.rs`). The grid, radio and 1 to 10 s adverts are
`scale.py`'s. Traffic starts at 60 s, is counted from its first packet to its
last at 120 s, and a packet counts as delivered if it arrives by 122 s.

    WF_KEEP_RULE=used WF_SLOTS=32 python sim/scenarios/keep_rule.py \
        --traffic both --nodes 40 --seeds 0 1 2 3

Traffic, all at 0.5 packets/s per flow unless named:

- `to-hq`, `from-hq`, `both`: between HQ (a corner) and every other radio;
- `pairs`: as many flows as radios, each between two drawn from the seed;
- `hog:R[:I]`: every radio but one to HQ, while that one, radio I (default the
  middle of the grid), sends R packets/s to every address. Its own packets are not counted.

It prints one JSON line per seed. `converged_s` is the first moment every radio
held a route to HQ at once, and `None` if there was none before the traffic.
"""

from __future__ import annotations

import argparse
import json
import os
from random import Random

import wayfinder_py as wf
from scale import HQ, MEASURE_S, STREAM_HZ, WARMUP_S, build_simulation


def run(n: int, seed: int, traffic: str, start_s: float) -> dict:
    wf.take_evictions()
    sim, names = build_simulation(n, seed)
    others = names[1:]
    end_s = WARMUP_S + MEASURE_S

    def stream(src: str, dest: str, hz: float = STREAM_HZ):
        return sim.stream(
            src, dest, rate_hz=hz, start_s=start_s, duration_s=end_s - start_s
        )

    groups: dict[str, list] = {}
    if traffic in ("to-hq", "both"):
        groups["to_hq"] = [stream(m, HQ) for m in others]
    if traffic in ("from-hq", "both"):
        groups["from_hq"] = [stream(HQ, m) for m in others]
    if traffic == "pairs":
        rng = Random(seed)
        groups["pairs"] = [stream(*rng.sample(names, 2)) for _ in names]
    if traffic.startswith("hog:"):
        _, rate, *at = traffic.split(":")
        hog = names[int(at[0]) if at else n // 2]
        groups["to_hq"] = [stream(m, HQ) for m in others if m != hog]
        for m in names:
            if m != hog:
                stream(hog, m, float(rate))
    assert groups, f"unknown traffic {traffic}"

    sim.record("all_to_hq", lambda s: all(s.has_route(m, HQ) for m in others))
    rec = sim.run(until_s=WARMUP_S, sample_interval_ms=500)
    converged = next(
        (t for t, ok in zip(rec.times_s, rec.column("all_to_hq")) if ok), None
    )
    frames = -sum(sim.tx_frames(m) for m in names)
    sim.run(until_s=end_s + 2.0, sample_interval_ms=5000)
    frames += sum(sim.tx_frames(m) for m in names)

    evicted = [e for e in wf.take_evictions() if e[1] >= WARMUP_S * 1000]
    hq = bytes(sim.mac(HQ).bytes)
    of_hq = [e for e in evicted if bytes(e[2]) == hq]
    held = sorted(e[6] for e in of_hq)
    out = {
        "rule": os.environ.get("WF_KEEP_RULE", "used"),
        "slots": os.environ.get("WF_SLOTS"),
        "traffic": traffic,
        "nodes": n,
        "seed": seed,
        "start_s": start_s,
        "converged_s": converged,
        "frames_per_node_s": round(frames / (n * MEASURE_S), 1),
        "evictions": len(evicted),
        "evicted_in_use": sum(e[4] <= 2 for e in evicted),
        "hq_evictions": len(of_hq),
        "hq_never_used": sum(not e[5] for e in of_hq),
        "hq_in_use": sum(e[4] <= 2 for e in of_hq),
        "hq_nodes": len({bytes(e[0]) for e in of_hq}),
        "hq_held_ms_median": held[len(held) // 2] if held else None,
    }
    for name, flows in groups.items():
        fates = [f.fates(start_s=WARMUP_S) for f in flows]
        total = {k: sum(f[k] for f in fates) for k in fates[0]}
        out[name] = round(100 * total["delivered"] / sum(total.values()), 1)
        out[name + "_fates"] = total
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--traffic", default="both")
    parser.add_argument("--nodes", type=int, default=40)
    parser.add_argument("--seeds", type=int, nargs="+", default=[0])
    parser.add_argument("--start-s", type=float, default=WARMUP_S)
    args = parser.parse_args()
    for seed in args.seeds:
        print(json.dumps(run(args.nodes, seed, args.traffic, args.start_s)), flush=True)
