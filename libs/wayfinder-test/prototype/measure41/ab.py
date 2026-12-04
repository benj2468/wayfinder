"""A/B harness for the reception-ratio prototype (design 41).

usage: ab.py OUT.json [--picks PICKS.json] [--seeds N]
Without --picks it picks each seed's flow (probe run) and records it in OUT.
With --picks it reuses the baseline's flows, so both builds stream the same pair.
"""

import argparse
import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, "sim/scenarios")
import reroute_sweep as rs
from wayfinder_sim.randomise import draw_field

ap = argparse.ArgumentParser()
ap.add_argument("out")
ap.add_argument("--picks")
ap.add_argument("--seeds", type=int, default=40)
a = ap.parse_args()
picks = json.loads(Path(a.picks).read_text())["picks"] if a.picks else {}
rows = []
for seed in range(a.seeds):
    draw = draw_field(seed, rs.RANGES)
    if a.picks:
        p = picks.get(str(seed))
        if p is None:
            continue
        pick = rs.FlowPick(p["src"], p["dst"], tuple(p["path"]), p["bottleneck"])
    else:
        pick = rs.pick_flow(draw)
        if pick is None:
            continue
        picks[str(seed)] = dataclasses.asdict(pick)
    f = rs.run_failure(draw, pick, keepalive_ms=None)
    row = dataclasses.asdict(f)
    rows.append(row)
    print(
        seed,
        f.outcome,
        f"before {f.delivered_before:.2f} restored {f.restored_s} after {f.delivered_after:.2f} held {f.held_after}",
        flush=True,
    )
Path(a.out).write_text(json.dumps({"picks": picks, "rows": rows}, indent=1))
