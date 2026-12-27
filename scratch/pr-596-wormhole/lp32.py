# lp32.py <checkout> <starts> <procs>: longest stretch of looped data; adverts 0.2-32 s, outages at random times, no attacker
import sys,random
from exp import *
def run(a):
    n,down,i=a; g=random.Random(i); ns=[f"n{k}" for k in range(n)]; t1=g.uniform(200,1100); t2=t1+g.uniform(300,900)
    class O:
        def evaluate(s,tx,rx,t,rng): return ChannelSample(metrics=wf.PyLinkMetrics(quality=255),delivery_probability=0.0 if t1<=t<t1+down or t2<=t<t2+down else 1.0)
    links=[*(pair(a,b,P()) for k,a in enumerate(ns) for b in ns[k+1:]),*(pair(x,"b",O()) for x in ns),pair("b","g",P())]
    s=Simulation([Node(x,credential=Credential(),trickle=(200,32000)) for x in [*ns,"b","g"]],links,seed=i,mesh=Mesh(mesh_id=1,root_seed=bytes([7])*32))
    fs=[s.stream(x,"g",rate_hz=5.,start_s=20.,duration_s=2200.) for x in ns]; s.run(until_s=2221.)
    lo={int(t) for f in fs for q,t in f.sent if len(f.hops(q))>10}; L=c=0
    for t in range(2221): c=c+1 if t in lo else 0; L=max(L,c)
    return st.mean(f.delivery_ratio() for f in fs),sum(len(f.hops(q)) for f in fs for q,_ in f.sent)/sum(len(f.sent) for f in fs),L
if __name__=="__main__":
    n=int(sys.argv[2]); js=[(2,30),(3,30),(3,60),(5,30)]
    with ProcessPoolExecutor(int(sys.argv[3])) as ex: rs=list(ex.map(run,[(*j,s) for j in js for s in range(n)]))
    for i,j in enumerate(js):
        r=rs[i*n:i*n+n]; print(f"{sys.argv[1][-5:]} nodes {j[0]} down {j[1]} s twice: deliv {st.mean(x[0] for x in r):.3f} sent/pkt {st.mean(x[1] for x in r):.2f} max {max(x[1] for x in r):.2f} | runs looping >3 s {sum(x[2]>3 for x in r)}/{n}, longest {max(x[2] for x in r)} s",flush=True)
