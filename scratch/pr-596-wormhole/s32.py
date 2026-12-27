# s32.py <checkout> <seeds> <procs>: default 32 s adverts, no attacker. n nodes on one relay (up pattern), or a steady ring
import sys
from exp import *
RATE=float(sys.argv[4])
@dataclasses.dataclass(frozen=True)
class Out:
    p:float; d:float
    def evaluate(self,tx,rx,t,rng):
        return ChannelSample(metrics=wf.PyLinkMetrics(quality=255),delivery_probability=0.0 if t>=self.p and (t-PH)%self.p<self.d else 1.0)
PH=float(sys.argv[6])
seg=lambda ns:[pair(a,b,P()) for i,a in enumerate(ns) for b in ns[i+1:]]
def run(a):
    n,down,period,seed=a; ns=[f"n{i}" for i in range(n)]; up=(Out(period,down) if down else P())
    s=Simulation([*(Node(x,credential=Credential(),trickle=(1000,32000)) for x in [*ns,"b","g"])],[*seg(ns),*(pair(x,"b",up) for x in ns),pair("b","g",P())],seed=seed,mesh=Mesh(mesh_id=1,root_seed=bytes([7])*32))
    c=collections.Counter(); o=s._send_on
    def f(l,nm,i,fr): c["data" if fr[14] in(3,4,15,17) else "ctl"]+=len(fr); o(l,nm,i,fr)
    s._send_on=f
    fs=[s.stream(x,"g",rate_hz=RATE,start_s=200.,duration_s=3600.) for x in ns]; s.run(until_s=3801.)
    return st.mean(f.delivery_ratio() for f in fs),sum(len(f.hops(q)) for f in fs for q,_ in f.sent)/sum(len(f.sent) for f in fs),c["ctl"]/1e3,c["data"]/1e3
if __name__=="__main__":
    n=int(sys.argv[2]); js=eval(sys.argv[5])
    with ProcessPoolExecutor(int(sys.argv[3])) as ex: rs=list(ex.map(run,[(*j,s) for j in js for s in range(n)]))
    for i,j in enumerate(js):
        r=rs[i*n:i*n+n]; m=[st.mean(x[k] for x in r) for k in range(4)]
        print(f"{sys.argv[1][-5:]} nodes {j[0]} down {j[1]} in {j[2]} s: deliv {m[0]:.3f} sent/pkt {m[1]:.2f} [{min(x[1] for x in r):.2f}-{max(x[1] for x in r):.2f}] ctl kB {m[2]:.0f} data kB {m[3]:.0f}",flush=True)
