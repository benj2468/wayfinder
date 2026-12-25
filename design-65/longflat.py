"""Why a long flat mesh loses far packets: route quality and packet fates by distance (24x5 grid)."""
import sys, random, statistics as st
from collections import Counter, defaultdict
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
seed=int(sys.argv[1]); W=24; n=[(x,y) for x in range(W) for y in range(5)]; nm=[f"n{i}" for i in range(len(n))]
R=FreeSpacePathLoss(tx_power_dbm=24.,max_range_m=700.,delivery_steepness=1.)
s=Simulation([Node(a,mobility=Static(Vec3(x*450.,y*450.,2.)),trickle=(1000,10000)) for a,(x,y) in zip(nm,n)],
 [Link(tuple(nm),R,name="c",medium=Medium(FixedRate(6e6,overhead_bytes=30),csma=WIFI_6M),tx_delay_s=0.)],seed=seed,timing="arrival")
rng=random.Random(seed); fl=[]
for _ in range(150):
    i,j=rng.sample(range(len(n)),2); fl.append((max(abs(n[i][0]-n[j][0]),abs(n[i][1]-n[j][1])),i,j,s.stream(nm[i],nm[j],rate_hz=.5,start_s=60+rng.random(),duration_s=20)))
s.run(until_s=82,sample_interval_ms=5000)
g=defaultdict(Counter); tq=defaultdict(list)
for d,i,j,f in fl:
    b=min(d//4,5); g[b].update(f.fate(q) for q,_ in f.sent); tq[b].append(s.tq_to(nm[i],nm[j]) or 0)
for b in sorted(g): t=sum(g[b].values()); print(f"hops {b*4}-{b*4+3}: median quality {st.median(tq[b]):.0f}/255",{k:f"{100*v/t:.0f}%" for k,v in g[b].items()})
