"""python crowd.py LAYOUT SEED  (LOOPRULE in env): crowded mesh, all send to n0. Prints one JSON line."""
import json,os,random,sys,time
sys.path[:0]=['/tmp/k/p_'+os.environ.get('WH','loop'),'/tmp/pydeps','/tmp/k/bsim/sim/src']
import wayfinder_py as wf
src=open('/tmp/k/dev/wf-22cc/kcb.py').read()
src=src[src.index('layout, seed ='):src.index('t0 = time.time()')]
src=src.replace('if W[0] == "h"','if False')
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.link import Link
from wayfinder_sim.medium import WIFI_6M, FixedRate, Medium
from wayfinder_sim.mobility import Static, Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
HZ=float(os.environ.get('HZ',1)); src=src.replace('b != a]), 1.0)','b != a]), HZ)').replace('names[0], 0.5)','names[0], 0.5*HZ)')
exec(src)
C=lambda: getattr(getattr(wf,'PyDriver',None) or wf.Driver,'loop_counts',lambda:(0,0))()
t0=time.time()
sim.run(until_s=WARM,sample_interval_ms=5000); b0=sum(sim.tx_bytes(n) for n in names); c0=C()
sim.run(until_s=WARM+WINDOW+3,sample_interval_ms=5000); c1=C()
pct=lambda fs: round(100*sum(len(f.received) for f in fs)/sum(len(f.sent) for f in fs),2)
print(json.dumps(dict(wh=os.environ.get('WH','loop'),hz=HZ,rule=int(os.environ.get('LOOPRULE',0)),layout=layout,seed=seed,pairs=pct(pairs),sink=pct(sink),kb=(sum(sim.tx_bytes(n) for n in names)-b0)//1000,rep=c1[0]-c0[0],relay=c1[1]-c0[1],wall=round(time.time()-t0))),flush=True)
