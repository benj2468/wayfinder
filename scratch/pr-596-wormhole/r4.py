# Round 4: shapes aimed at the "withhold" and "late" rules. r4.py <checkout> <part> <seeds> <procs>
import sys
from exp import *
from wayfinder_sim.topology import shared_lan
seg=lambda ns:[pair(a,b,P()) for i,a in enumerate(ns) for b in ns[i+1:]]
def attack(a):
    heard,hops,loss,second,kill,seed=a; T=300.; far=("hq",)
    if second and second[0]=="far": far,second=second[1:],()
    ch=["hq",*(f"r{i}" for i in range(1,hops)),"field"]; ch2=lambda:L(loss) if loss else P()
    class Late:  # perfect until 30 s so the mesh converges
        def evaluate(s,tx,rx,t,rng): return (P() if t<30 or not loss else L(loss)).evaluate(tx,rx,t,rng)
    links=[*path(ch,Late()),*(pair(v,"eve_a",P()) for v in far),*(pair(v,"eve_b",P()) for v in heard)]
    ev=["eve_a","eve_b"]
    if second: # a second tunnel to another victim, listening at r1
        links+=[pair("r1","eve_c",P()),*(pair(v,"eve_d",P()) for v in second)]; ev+=["eve_c","eve_d"]
    if kill: links+=[pair("r2","alt",P()),pair("alt","field",P())]
    s=mk([*ch,*(["alt"] if kill else [])],links,seed,ev)
    s.wormhole("eve_a","eve_b",passes=control_only,at_s=30.)
    if second: s.wormhole("eve_c","eve_d",passes=control_only,at_s=30.)
    if kill:
        for i in range(4): s.fail_node("r3",at_s=90.+60*i,recover_s=110.+60*i)
    f=s.stream("field","hq",rate_hz=10.,start_s=30.,duration_s=T); s.run(until_s=31+T)
    c=s.ctl; return f.delivery_ratio(),f.delivery_ratio(start_s=30+.75*T),sum(v for k,v in c.items() if k!="data")/1e3,c["data"]/1e3
def share(a):
    n,how,seed=a; ns=[f"n{i}" for i in range(n)]; up=Up(60,55) if how=="out" else L(how)
    s=mk([*ns,"b","g"],[*seg(ns),*(pair(x,"b",up) for x in ns),pair("b","g",P())],seed)
    fs=[s.stream(x,"g",rate_hz=5.,start_s=20.,duration_s=300.) for x in ns]; s.run(until_s=321.)
    c=s.ctl; return st.mean(f.delivery_ratio() for f in fs),sum(len(f.hops(q)) for f in fs for q,_ in f.sent)/sum(len(f.sent) for f in fs),sum(v for k,v in c.items() if k!="data")/1e3,c["data"]/1e3
F,R3,R2,R1="field","r3","r2","r1"
P_={"place":[((F,R3),4,0,(),0),((F,R2),4,0,(),0),((F,R1),4,0,(),0),((R3,),4,0,(),0),((R2,),4,0,(),0),((F,R3,R2,R1),4,0,(),0),((F,"r7"),8,0,(),0),((F,"r7","r6","r5"),8,0,(),0),((R3,R2),4,0,(),0)],
 "loss":[((F,),4,.2,(),0),((F,R3),4,.1,(),0),((F,R3),4,.2,(),0),((F,R3,R2),4,.1,(),0)],
 "second":[((F,),4,0,(F,),0),((F,),4,0,(R3,),0),((F,R3),4,0,(F,R3),0)],
 "far":[((F,),4,0,("far","hq",R1),0),((F,),4,0,("far",R1),0),((F,),4,0,("far","hq",R1,R2),0),((F,),6,0,("far","hq",R1),0),((F,),8,0,("far","hq",R1),0),((F,"r7"),8,0,("far","hq",R1),0),((F,),4,0,(F,),0),((F,"r7","r6"),8,0,(),0),((F,"r7","r6","r5"),8,0,(),0)],
 "kill":[((F,),4,0,(),1),((F,R3),4,0,(),1),((),4,0,(),1)]}
S_=[(2,"out"),(3,"out"),(4,"out"),(5,"out"),(6,"out"),(3,.5),(5,.5),(3,.7),(5,.7)]
if __name__=="__main__":
    part=sys.argv[2]; n=int(sys.argv[3]); fn,js=(share,S_) if part=="share" else (attack,P_[part])
    with ProcessPoolExecutor(int(sys.argv[4])) as ex: rs=list(ex.map(fn,[(*j,s) for j in js for s in range(n)]))
    for i,j in enumerate(js):
        r=rs[i*n:i*n+n]; m=[st.mean(x[k] for x in r) for k in range(4)]
        print(f"{sys.argv[1][-5:]} {j!s:52} deliv {m[0]:.3f} [{min(x[0] for x in r):.2f}] {'sent/pkt' if part=='share' else 'last q'} {m[1]:.3f} [{min(x[1] for x in r):.2f}-{max(x[1] for x in r):.2f}] control kB {m[2]:.0f} data kB {m[3]:.0f}",flush=True)
