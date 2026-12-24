"""One run of design 63: run.py workload rule slots memory radios seed -> json line.

`WARM` (default 40) is how many simulated seconds pass before counting starts; 40 s are
then counted. A settled mesh gives the same figures at WARM=40 and WARM=100.
"""
import os,sys,json,random,math,time
w,pol,cap,mem,n,seed=sys.argv[1],*map(int,sys.argv[2:7])
os.environ.update(WF_POLICY=str(pol),WF_CAP=str(cap),WF_MEM=str(mem))
from wayfinder_sim.channel import FreeSpacePathLoss
from wayfinder_sim.mobility import Static,Vec3
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import shared_lan
t0=time.time(); side=math.ceil(math.sqrt(n)); names=["hq"]+[f"n{i}" for i in range(1,n)]
rng=random.Random(seed*7919+1)
nodes=[Node(m,mobility=Static(Vec3((i%side)*450.,(i//side)*450.,2.)),trickle=(1000,10000)) for i,m in enumerate(names)]
L2=[]
if w=="dual":
    L2=shared_lan(names,FreeSpacePathLoss(tx_power_dbm=9.,max_range_m=700.,delivery_steepness=.3)); L2=L2 if isinstance(L2,list) else [L2]
    import dataclasses; L2=[dataclasses.replace(l,name="weak") for l in L2]
s=Simulation(nodes,(lambda a:(a if isinstance(a,list) else [a])+L2)(shared_lan(names,FreeSpacePathLoss(tx_power_dbm=24.,max_range_m=700.,delivery_steepness=1.))),seed=seed)
W,M=float(os.environ.get('WARM',40)),40.; others=names[1:]; g={}
def st(k,a,b,r,start=None,dur=None):
    a0=W if start is None else start
    g.setdefault(k,[]).append(s.stream(a,b,rate_hz=r,start_s=a0+rng.random()/r,duration_s=(M if dur is None else dur)))
T=W+M; marks=None
if w in("hq","dual"):
    for m in others: st("to",m,"hq",.5); st("from","hq",m,.5)
elif w=="mix":   # heavy flows, light periodic reports, all in one mesh
    for a,b in [rng.sample(others,2) for _ in range(6)]: st("heavy",a,b,4)
    for m in others: st("to",m,"hq",.1,W-15,M+15); st("from","hq",m,.1,W-15,M+15)
elif w=="skew":  # HQ sends to everyone, at very uneven rates; everyone reports back
    for m in others: st("from%g"%(r:=rng.choice([.1,.5,4])),"hq",m,r,W-15,M+15); st("to",m,"hq",.2)
elif w=="skew2":  # everything in use every round, 0.5 to 8 packets/s
    for m in others: st("from%g"%(r:=rng.choice([.5,.5,.5,2,8])),"hq",m,r,W-15,M+15); st("to",m,"hq",.2)
elif w in("pin","pinhard"):  # one member sends to every address, to hold all the slots
    x=rng.choice(others)
    for m in others:
        if m!=x: st("to",m,"hq",.5); s.stream(x,m,rate_hz=.5 if w=="pin" else 4,start_s=W-15+rng.random(),duration_s=M+15)
    for a,b in [rng.sample([o for o in others if o!=x],2) for _ in range(10)]: st("pairs",a,b,.5)
elif w in("ghost","ghosttx"):  # one member invents 40 radios; the real mesh fits
    import wayfinder_py as wf, itertools
    from wayfinder_sim import forge
    x=names[(side//2)*side+side//2]; gs=[wf.PyMac(bytes((2,0,0,0,9,i))) for i in range(40)]
    for m in others: st("to",m,"hq",.5); st("from","hq",m,.5)
    c=itertools.count(40)
    s.flood(x,lambda:(lambda k:forge.link_frame(wf.PyMac.BROADCAST,s.mac(x),forge.ogm(orig=gs[k%40],seqno=k//40)))(next(c)),rate_hz=8,start_s=20,duration_s=T-20)
    if w=="ghosttx":
        c2=itertools.count(); i=names.index(x); nb=[names[j] for j in(i-1,i+1,i-side,i+side)]
        s.flood(x,lambda:(lambda k:forge.link_frame(s.mac(nb[k//40%4]),s.mac(x),bytes((3,forge.OGM_VERSION,20))+bytes(gs[k%40].bytes)+b"x"*20))(next(c2)),rate_hz=32,start_s=22,duration_s=T-22)
elif w=="shift":  # who HQ talks to changes every 15 s
    T=W+45
    for i in range(3):
        for m in rng.sample(others,cap//2): st("from","hq",m,1,W+15*i,15)
    for m in others: st("to",m,"hq",.2)
elif w=="peer":  # every node talks to 3 random others at mixed rates
    for a in names:
        for b in rng.sample([x for x in names if x!=a],3): st("p%g"%(r:=rng.choice([.1,.5,2])),a,b,r,W-10,M+10)
elif w in("die","leave"):
    k=3 if w=="die" else max(4,n//9); T=W+45
    s.run(until_s=W-5)
    pool=[names[i] for i in range(n) if i%side in range(1,side-1) and 0<i//side<side-1]
    if w=="die":
        # relays next to HQ's corner region, on the way for the most
        c={}
        for m in others:
            for h in (s.route_path(m,"hq") or ())[1:-1]: c[h]=c.get(h,0)+1
        dead=[x for x,_ in sorted(c.items(),key=lambda t:-t[1])[1:6:2]]
    else: dead=rng.sample(others,k)
    live=[m for m in others if m not in dead]
    for d in dead: s.fail_node(d,at_s=W+.001)
    for m in live: st("to",m,"hq",.5,W-5,50); st("from","hq",m,.5,W-5,50)
    for d in dead: s.stream("hq",d,rate_hz=.5,start_s=W-5,duration_s=50)   # nobody tells HQ they left
    marks=[(W+i*15,W+(i+1)*15) for i in range(3)]
s.run(until_s=W-10 if w not in("die","leave") else W-5+.001)
f0=sum(s.tx_frames(m) for m in names); a=W-10 if w not in("die","leave") else W-5
s.run(until_s=T+1)
if os.environ.get("WF_LOG"): print("hq", s.mac("hq"), file=sys.stderr)
def R(fl,lo=W,hi=T-1):
    x=[(q in f.received) for f in fl for q,t in f.sent if lo<=t<hi]; return round(100*sum(x)/len(x),2) if x else None
o={k:([R(v,*m) for m in marks] if marks else R(v)) for k,v in sorted(g.items())}
fl=[R([f]) or 0 for v in g.values() for f in v]
print(json.dumps(dict(w=w,pol=pol,cap=cap,mem=mem,n=n,seed=seed,**o,starved=sum(x<20 for x in fl),fps=round((sum(s.tx_frames(m) for m in names)-f0)/n/(T+1-a),1),wall=round(time.time()-t0))))
