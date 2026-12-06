import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, "sim/scenarios")
import reroute_sweep as rs
from wayfinder_sim.randomise import draw_field

out, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
picks = {}
for seed in range(lo, hi):
    p = rs.pick_flow(draw_field(seed, rs.RANGES))
    if p is not None:
        picks[str(seed)] = dataclasses.asdict(p)
Path(out).write_text(json.dumps({"picks": picks}))
