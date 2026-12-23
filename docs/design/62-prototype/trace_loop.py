import sys,pickle
from scenes import *
V=sys.argv[1]
r=pickle.load(open(f"{V}_r2yk.pkl","rb")); m=pickle.load(open("main_r2yk.pkl","rb"))
print(V,sum(1 for x in r if x and x[2]),"runs; top",sorted([(x[2],i,m[i][2]) for i,x in enumerate(r) if x and x[2]],reverse=True)[:8])
print("main runs",sum(1 for x in m if x and x[2]))
seed=max((x[2],i) for i,x in enumerate(r) if x)[1]
s=sim_("abcd",[(("a","b"),.8,250),(("b","d"),.8,250),(("a","c"),.8,180),(("c","d"),.8,180)],seed,5000)
f=s.stream("a","d",rate_hz=5,start_s=9,duration_s=272); s.run(until_s=12); v=s.next_hop("a","d"); s.fail_node(v,at_s=12.001)
def tab(s):
    o={}
    for n in "ac":
        for rec in s.driver(n).originator_table():
            if s.node_for_mac(rec.originator)=="d": o[n]=(s.node_for_mac(rec.best_next_hop) if rec.best_next_hop else None, [ (s.node_for_mac(p.neighbor),)+tuple(getattr(p,k) for k in dir(p) if not k.startswith("_") and k!="neighbor") for p in rec.paths])
    return o
s.record("t",tab); rr=s.run(until_s=90,sample_interval_ms=500)
last=None
for t,x in zip(rr.times_s,rr.column("t")):
    k=str({n:(y[0]) for n,y in x.items()}) if x else None
    if x and k!=last: print(round(t,1),x); last=k
L=[t for q,t in f.sent if f.fate(q)=="looped"]; print("seed",seed,"killed",v,"loops",L[0],L[-1])
