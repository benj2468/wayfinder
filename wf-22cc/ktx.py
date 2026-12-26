"""Delivery with a small neighbour key cache (wf-k3y5). One JSON line per run.

  [WF_SKIP=1] WF_RULE=challenge|renew|data|lru|main python key-cache/run.py LAYOUT SEED

LAYOUT grid   30 radios on a jittered 450 m grid, about 8 in range of each
       dense  the same at 225 m, about 20 in range, so far more neighbours
              than keys and more than the four paths an originator record keeps
       room   24 radios, all in range

Every radio has a certificate and powers on at a random moment in the first
30 s. From 60 s, for 60 s, each sends one packet a second to a random other
(one way), and one every two seconds to n0.
"""

import json
import os
import random
import sys
import time

import os,re; W=os.environ['W']; _r=re.match(r'(h?)([zgcrf])(\d+)$',W); os.environ['CAP']=_r[3]; os.environ['RULES']=str(dict(z=0,g=1,c=2,r=3,f=0)[_r[2]]); os.environ['LAZYC']='0' if _r[2]=='f' else '1'; sys.path[:0]=['/tmp/k/p_u','/tmp/pydeps','/tmp/k/m/sim/src']
import wayfinder_py as wf
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh

layout, seed = sys.argv[1], int(sys.argv[2])
count, spacing = {"grid": (30, 450.0), "dense": (30, 225.0), "room": (24, 60.0), "small": (12, 450.0)}[layout]
WARM, WINDOW = 60.0, 60.0
rng = random.Random(seed * 7919 + 1)
names = [f"n{i}" for i in range(count)]


def place(i):
    j = lambda: rng.uniform(-0.15, 0.15) * spacing
    return Vec3((i % 6) * spacing + j(), (i // 6) * spacing + j(), 2.0)


mesh = Mesh(mesh_id=1, root_seed=bytes([seed + 1]) * 32)
nodes = [
    Node(
        n,
        credential=Credential(mesh=mesh),
        mobility=Static(place(i)),
        trickle=(1000, 10_000),
    )
    for i, n in enumerate(names)
]
radio = FreeSpacePathLoss(tx_power_dbm=24.0, max_range_m=700.0, delivery_steepness=1.0)
air = Medium(FixedRate(6e6, overhead_bytes=30), csma=WIFI_6M)
sim = Simulation(
    nodes,
    [Link(tuple(names), radio, name="c0", medium=air, tx_delay_s=0.0)],
    seed=seed,
    timing="arrival",
    mesh=mesh,
)
_m = bytes(sim.mac(names[0]).bytes).hex()
if W[0] == "h": os.environ["BIGMAC"] = _m
if os.environ.get("DBG"): print("mac", _m, os.environ.get("BIGMAC"))
for n in names:
    sim.fail_node(n, at_s=0.0, recover_s=0.1 + rng.random() * 30)


def flow(a, b, hz):
    return sim.stream(
        a, b, rate_hz=hz, start_s=WARM + rng.random() / hz, duration_s=WINDOW
    )


pairs = [flow(a, rng.choice([b for b in names if b != a]), 1.0) for a in names]
sink = [flow(a, names[0], 0.5) for a in names[1:]]
exec(open("/tmp/k/hook4.py").read())
t0 = time.time()
sim.run(until_s=WARM, sample_interval_ms=5000)
drops0, refused0 = getattr(wf, "key_cache_counts", lambda: (0, 0))()
sim.run(until_s=WARM + WINDOW + 3, sample_interval_ms=5000)
drops, refused = getattr(wf, "key_cache_counts", lambda: (0, 0))()


def pct(flows):
    return round(
        100 * sum(len(f.received) for f in flows) / sum(len(f.sent) for f in flows), 2
    )


rule = os.environ.get("WF_RULE", "challenge")
row = {
    'kb': sum(sim.tx_bytes(n) for n in names)//1000,
    "rule": rule + ("+skip" if os.environ.get("WF_SKIP") else ""),
    "keys": W,
    "layout": layout,
    "seed": seed,
    "pairs": pct(pairs),
    "sink": pct(sink),
    "lost_flows": sum(len(f.received) < len(f.sent) / 2 for f in pairs + sink),
    "no_key_drops": drops - drops0,
    "refused": refused - refused0,
    "wall": round(time.time() - t0),
}
print(json.dumps(row), flush=True)
