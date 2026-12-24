import sys
from e import *
from multiprocessing import Pool
import statistics as st
def one(a):
    bmax,loss,seed=a
    T=max(240,bmax*8)
    s=Simulation([Node("a",trickle=(1000,32000)),Node("b",trickle=(1000,bmax*1000))],[Link(("a","b"),Lossy(1-loss))],seed=seed,timing="arrival")
    f=s.stream("a","b",rate_hz=2,start_s=0,duration_s=T); s.run(until_s=T)
    o=[];seen=False;start=None
    for q,t in f.sent:
        if f.fate(q)!="not_sent":
            seen=True
            if start is not None:o.append(t-start);start=None
        elif seen and start is None:start=t
    if start is not None:o.append(T-start)
    return [x for x in o if x>.6]
if __name__=="__main__":
    with Pool(2) as p:
        for b in (8,32,64,128):
            for l in (.2,.35):
                r=p.map(one,[(b,l,s) for s in range(400)]); o=[x for y in r for x in y]
                print(sys.argv[1],"neighbour i_max",b,"loss",l,"runs with outage %.1f%%"%(100*sum(map(bool,r))/400),"median %.1f max %.1f"%(st.median(o),max(o)) if o else "",flush=True)
