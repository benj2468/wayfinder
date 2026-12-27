import json,os,sys
wh,seed,off,ka,src,dst=sys.argv[1:7]
sys.path[:0]=['/tmp/k/p_'+wh,'/tmp/pydeps','/tmp/k/loop/sim/src','/tmp/k/loop/sim/scenarios']
import reroute_sweep as r
seed,off=int(seed),int(off); ka=None if ka=='None' else int(ka)
d=r.draw_field(seed,r.RANGES)
if src=='pick':
    p=r.pick_flow(d,mac_seed=seed+off)
    if p is None: sys.exit()
    src,dst=p.src,p.dst
if src=='ends': src,dst=d.names[0],d.names[-1]
def go(stream):
    s=d.build_simulation(keepalive_ms=ka,mac_seed=seed+off)
    f=s.stream(src,dst,rate_hz=5,start_s=20,duration_s=20) if stream else None
    s.run(until_s=20); a=sum(s.tx_frames(n) for n in s.node_names)
    s.run(until_s=41); return f,sum(s.tx_frames(n) for n in s.node_names)-a
f,t=go(True)
print(json.dumps(dict(wh=wh,seed=seed,off=off,ka=ka,flow=src+'-'+dst,frames=t,sent=len(f._window(20,40)),fates=f.fates(20,40),del_=f.delivery_ratio(20,40))),flush=True)
