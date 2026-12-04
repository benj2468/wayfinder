"""Trace one seed's route and its originator entries over time (not for merge).

usage: trace_seed.py PICKS.json SEED T0 T1 [STEP]

Prints the forwarding chain from the flow's source to its destination every
STEP seconds (default 1) between T0 and T1, with each hop's paths to the
destination (`neighbour:last_tq s<last_seqno>`), then the first two looped
packets' hops. This is how seeds 103 and 91 of design 41 §4 were traced.
Run from the repository root.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, "sim/scenarios")
import reroute_sweep as rs
from wayfinder_sim.randomise import draw_field

picks_file, seed = sys.argv[1], int(sys.argv[2])
t0, t1 = float(sys.argv[3]), float(sys.argv[4])
step = float(sys.argv[5]) if len(sys.argv) > 5 else 1.0
p = json.loads(Path(picks_file).read_text())["picks"][str(seed)]
pick = rs.FlowPick(p["src"], p["dst"], tuple(p["path"]), p["bottleneck"])
draw = draw_field(seed, rs.RANGES)
sim = draw.build_simulation(keepalive_ms=None)
flow = sim.stream(
    pick.src,
    pick.dst,
    rate_hz=rs.RATE_HZ,
    start_s=rs.STREAM_START_S,
    duration_s=rs.END_S - rs.STREAM_START_S,
)
print("pick", pick)
dst = sim._states[pick.dst].mac
t = t0
while t <= t1:
    sim.run(until_s=t)
    chain = [pick.src]
    while chain[-1] != pick.dst and len(chain) < 8:
        h = sim.next_hop(chain[-1], pick.dst)
        chain.append(h)
        if h is None:
            break
    row = []
    for n in dict.fromkeys(c for c in chain if c and c != pick.dst):
        for r in sim.driver(n).originator_table():
            if r.originator == dst:
                ps = " ".join(
                    f"{sim.node_for_mac(q.neighbor)}:{q.last_tq}s{q.last_seqno}"
                    for q in r.paths
                )
                best = sim.node_for_mac(r.best_next_hop) if r.best_next_hop else None
                row.append(f"{n}[best {best} max {r.max_tq} | {ps}]")
    print(f"{t:5.1f} {'>'.join(map(str, chain))}  " + "  ".join(row))
    t += step
looped = [s for s, _ in flow.sent if flow.fate(s) == "looped"][:2]
for s in looped:
    print("looped", s, [(round(h.t_s, 2), h.sender, h.to) for h in flow.hops(s)][:8])
