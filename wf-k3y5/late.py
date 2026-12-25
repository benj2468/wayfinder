"""run.py WHEEL SEED [n]: n authenticated radios on a jittered grid, on at random over 30 s; delivery between random pairs at 60-90 s."""
import sys,random
w,seed=sys.argv[1],int(sys.argv[2]); n=int(sys.argv[3]) if len(sys.argv)>3 else 30
import os; LATE=int(os.environ.get("LATE",1)); SP=float(os.environ.get("SP",400))
sys.path[:0]=[w,'/tmp/pydeps','/tmp/k/src/sim/src']
import wayfinder_py as wf
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.mobility import Static,Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential,Mesh
r=random.Random(seed); m=Mesh(mesh_id=1,root_seed=bytes([seed+1])*32)
names=[f"n{i}" for i in range(n)]
pos=[Vec3((i%6)*SP+r.uniform(-.15*SP,.15*SP),(i//6)*SP+r.uniform(-.15*SP,.15*SP),2.) for i in range(n)]
s=Simulation([Node(a,credential=Credential(mesh=m),mobility=Static(p),trickle=(1000,10000)) for a,p in zip(names,pos)],
 [Link(tuple(names),FreeSpacePathLoss(tx_power_dbm=24.,max_range_m=650.,delivery_steepness=1.),name="air")],seed=seed,mesh=m)
for a in names[-LATE:]: s.fail_node(a,at_s=0.,recover_s=40.)
f=[s.stream(a,b,rate_hz=1,start_s=70,duration_s=30) for l in names[-LATE:] for o in r.sample(names[:-LATE],4) for a,b in ((l,o),(o,l))]
s.run(until_s=102,sample_interval_ms=5000)
nb=[sum(1 for q in pos if 0<((p.x-q.x)**2+(p.y-q.y)**2)**.5<600) for p in pos]
why={}
for x in f:
    for k,v in x.fates().items(): why[k]=why.get(k,0)+(v if isinstance(v,int) else len(v))
print(w.split('_')[-1],seed,f"{100*sum(len(x.received) for x in f)/sum(len(x.sent) for x in f):.1f}%",{k:v for k,v in why.items() if v},'neighbours max',max(nb),flush=True)
