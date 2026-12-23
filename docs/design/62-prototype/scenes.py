import sys, json, statistics as st
from dataclasses import dataclass
from multiprocessing import Pool
sys.path.insert(0, "/tmp/site/"+sys.argv[1]); sys.path.insert(0, "/home/user/wayfinder/sim/src")
import wayfinder_py as wf
from wayfinder_sim.channel import ChannelSample
from wayfinder_sim.node import Node
from wayfinder_sim.link import Link
from wayfinder_sim.scenario import Simulation
@dataclass(frozen=True)
class Lossy:
    p: float
    q: int = 220
    def evaluate(self, tx, rx, t, rng):
        return ChannelSample(metrics=wf.PyLinkMetrics(quality=self.q), delivery_probability=self.p, latency_ms=1.0)
TR=(1000,32000)
def sim_(names, links, seed, ka):
    return Simulation([Node(n,trickle=TR,tx_keepalive_interval_ms=ka) for n in names],
        [Link(e,Lossy(p,q)) for e,p,q in links], seed=seed, timing="arrival")
def join(a):
    loss, ka, seed = a
    s=sim_(["a","b"],[(("a","b"),1-loss,220)],seed,ka)
    f=s.stream("a","b",rate_hz=5,start_s=0,duration_s=240); s.run(until_s=240)
    out=[]; seen=False; start=None
    for q,t in f.sent:
        if f.fate(q)!="not_sent":
            seen=True
            if start is not None: out.append(t-start); start=None
        elif seen and start is None: start=t
    if start is not None: out.append(240-start)
    return out
def grid(a):
    kill, seed = a
    import importlib.util
    sys.path.insert(0,"/home/user/wayfinder/sim/scenarios"); import failover as F
    s=F.build_simulation(seed,TR); f=s.stream("team","hq",rate_hz=5,start_s=5,duration_s=kill+180)
    s.run(until_s=kill); p=s.route_path("team","hq")
    if not p or len(p)<3: return None
    s.fail_node(p[1],at_s=kill+.001); s.run(until_s=kill+180)
    w=f.fates(kill,kill+120)
    return f.restored_after(kill+.01), f.delivery_ratio(kill,kill+120), sum(w.values()) and w["looped"]/sum(w.values()), f.delivery_ratio(5,kill)
def relay(a):
    kill, loss, ka, seed = a
    # b is the better relay, c the spare
    s=sim_("abcd",[(("a","b"),1-loss,250),(("b","d"),1-loss,250),(("a","c"),1-loss,180),(("c","d"),1-loss,180)],seed,ka)
    f=s.stream("a","d",rate_hz=5,start_s=kill-3,duration_s=kill+260)
    s.run(until_s=kill)
    v=s.next_hop("a","d")
    if v not in ("b","c"): return None
    s.fail_node(v,at_s=kill+.001)
    s.run(until_s=kill+260)
    return f.restored_after(kill+.01, ratio=.95 if not loss else .5), f.delivery_ratio(kill,kill+120), sum(f.fate(q)=="looped" for q,_ in f.sent)
def go(x): return globals()[x[0]](x[1])
if __name__=="__main__":
    n=int(sys.argv[2]); jobs=[]
    J=[(l,k) for l in (.1,.2,.35) for k in (None,)]+[(.2,5000)]
    R=[(12,0,None),(12,.1,None),(400,0,None),(400,.1,None),(400,0,5000)]
    G=[20,300]
    with Pool(int(sys.argv[3])) as p:
        for c in J:
            r=p.map(go,[("join",(*c,s)) for s in range(n)]); o=[x for y in r for x in y]
            print(sys.argv[1],"join loss,ka",c,"runs losing route %.0f%%"%(100*sum(map(bool,r))/n),"n outages",len(o),"median/max back %.1f %.1f s"%(st.median(o),max(o)) if o else "", "no route s/run %.2f"%(sum(o)/n))
        for c in R:
            r=[x for x in p.map(go,[("relay",(*c,s)) for s in range(n//3)]) if x]
            t=[x[0] if x[0] is not None else 260 for x in r]
            print(sys.argv[1],"relay kill,loss,ka",c,len(r),"restored median %.1f p90 %.1f max %.1f"%(st.median(t),sorted(t)[int(.9*len(t))],max(t)),"delivery120 %.3f loops %d"%(st.mean(x[1] for x in r),sum(x[2] for x in r)),flush=True)
        for k in G:
            r=[x for x in p.map(go,[("grid",(k,s)) for s in range(n//6)]) if x]
            t=[x[0] if x[0] is not None else 180 for x in r]
            print(sys.argv[1],"grid kill",k,len(r),"restored median %.1f p90 %.1f"%(st.median(t),sorted(t)[int(.9*len(t))]),"delivery120 %.3f looped %.4f before %.3f"%tuple(st.mean(x[i] for x in r) for i in (1,2,3)),flush=True)
