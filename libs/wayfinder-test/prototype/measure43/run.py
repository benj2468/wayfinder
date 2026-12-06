import dataclasses
import json
import sys
from pathlib import Path

sys.path.insert(0, "sim/scenarios")
import reroute_sweep as rs
import wayfinder_py
from wayfinder_sim.randomise import draw_field

out, picksf = sys.argv[1], sys.argv[2]
picks = json.loads(Path(picksf).read_text())["picks"]
rows = {}
for seed in sorted(picks, key=int):
    p = picks[seed]
    pick = rs.FlowPick(p["src"], p["dst"], tuple(p["path"]), p["bottleneck"])
    c0 = wayfinder_py.proto43_counts()
    f = rs.run_failure(draw_field(int(seed), rs.RANGES), pick, keepalive_ms=None)
    rows[seed] = dataclasses.asdict(f)
    rows[seed]["slot"] = [b - a for a, b in zip(c0, wayfinder_py.proto43_counts())]
    print(seed, f.outcome, f"{f.delivered_before:.2f}", flush=True)
Path(out).write_text(json.dumps({"picks": picks, "rows": rows}, indent=1))
