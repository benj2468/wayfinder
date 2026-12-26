import sys,json,collections,statistics as st
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,sys.argv[1]+"/sim/scenarios"); sys.path.insert(0,sys.argv[1]+"/sim/tests")
import red_team
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.medium import Medium,FixedRate
from wayfinder_sim.node import Node
from wayfinder_sim.mobility import Static,Vec3
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential,Mesh
from wayfinder_sim.topology import pair,path
from wayfinder_sim.wormhole import control_only
from wayfinder_sim.link import Link
import dataclasses
import wayfinder_py as wf
from wayfinder_sim.channel import ChannelSample
@dataclasses.dataclass(frozen=True)
class Up:
    p:float; on:float
    inv:bool=False
    def evaluate(self,tx,rx,t,rng):
        u=(t%self.p<self.on)!=self.inv
        return ChannelSample(metrics=wf.PyLinkMetrics(quality=255),delivery_probability=1.0 if u else 0.0)
@dataclasses.dataclass(frozen=True)
class L:
    loss:float
    def evaluate(self,tx,rx,t,rng):
        return ChannelSample(metrics=wf.PyLinkMetrics(quality=255),delivery_probability=1-self.loss)
P=PerfectWire
def mk(names,links,seed,extra=()):
    s=Simulation([*(Node(n,credential=Credential(),mobility=Static(Vec3(x=float(i)))) for i,n in enumerate(names)),*(Node(e) for e in extra)],links,seed=seed,mesh=Mesh(mesh_id=1,root_seed=bytes([7])*32))
    s.ctl=collections.Counter(); o=s._send_on
    def f(link,name,iface,frame):
        t=frame[14]
        s.ctl["data" if t in(3,4,15,17) else {8:"chal",9:"resp",1:"ogm"}.get(t,"other")]+=len(frame); o(link,name,iface,frame)
    s._send_on=f; return s
def watch(s,src,dst,t0,T,bad=None):
    hops=collections.Counter()
    for i in range(1,int(T*2)+1):
        s.run(until_s=t0+i*.5); hops[str(s.next_hop(src,dst))]+=1
    return {k:round(v/(T*2),3) for k,v in hops.items()}
def alarms(s,n):
    try: return sum(k=="next_hop_not_delivering" for k,_ in s.driver(n).alarms())
    except AttributeError: return 0
def tunnel(k,seed,T=300):
    ch=["hq","r1","r2","r3","field"]; cl=[f"c{i}" for i in range(k)]
    links=[*path(ch,P()),*(pair("hq",c,P()) for c in cl),*(pair(x,"eve_a",P()) for x in ["hq",*cl]),pair("field","eve_b",P())]
    s=mk([*ch,*cl],links,seed,["eve_a","eve_b"]); s.wormhole("eve_a","eve_b",passes=control_only,at_s=30.)
    f=s.stream("field","hq",rate_hz=10.,start_s=30.,duration_s=float(T)); s.run(until_s=30.)
    h=watch(s,"field","hq",30,T); return f.delivery_ratio(),1-h.get("r3",0)-h.get("None",0),h.get("None",0),s.ctl,alarms(s,"field")
def generic(names,links,seed,dst,T=300,rate=10.,act=None):
    s=mk(names,links,seed); 
    if act: act(s)
    f=s.stream("a",dst,rate_hz=rate,start_s=20.,duration_s=float(T)); s.run(until_s=20.)
    h=watch(s,"a",dst,20,T); return f.delivery_ratio(),1-h.get("b",0)-h.get("None",0),h.get("None",0),s.ctl,alarms(s,"a")
tri=lambda x:[pair("a","b",x),pair("a","c",P()),pair("c","b",P())]
def relay(p,seed): return generic("abcd",[pair("a","b",Up(2*p,p)),pair("a","c",Up(2*p,p,True)),pair("b","d",P()),pair("c","d",P())],seed,"d")
def idle(seed): return generic("abc",tri(P()),seed,"b",rate=.01)
def steady(seed): return generic("abc",tri(P()),seed,"b")
def reboot(who,seed,down=2): return generic("abc",tri(P()),seed,"b",act=lambda s:[s.fail_node(who,at_s=60.+60*i,recover_s=60.+60*i+down) for i in range(4)])
def cong(rate,seed):
    links=[pair("a","b",P(),medium=Medium(phy=FixedRate(20_000.),queue_limit=16)),pair("a","c",P()),pair("c","b",P())]
    return generic("abc",links,seed,"b",rate=rate)
def cong2(rate,seed):
    m=lambda n,x,y:pair(x,y,P(),medium=Medium(phy=FixedRate(20_000.),queue_limit=16))
    return generic("abc",[m("ab","a","b"),m("ac","a","c"),m("cb","c","b")],seed,"b",rate=rate)
def fast(rate,seed):
    return generic("abc",[pair("a","b",P(),medium=Medium(phy=FixedRate(50_000.),queue_limit=16)),pair("a","c",P()),pair("c","b",P())],seed,"b",rate=rate,T=120)
def slow2(rate,seed):
    m=lambda x,y,r:pair(x,y,P(),medium=Medium(phy=FixedRate(r),queue_limit=16))
    return generic("abc",[m("a","b",50_000.),m("a","c",25_000.),m("c","b",25_000.)],seed,"b",rate=rate,T=120)
C={**{f"slow{r}":(slow2,r) for r in(500,)},**{f"tun{k}":(tunnel,k) for k in(0,1,2,4,8,12)},"relay20":(relay,20),"relay40":(relay,40),"idle":(idle,),"steady":(steady,),"rebootA":(reboot,"a"),"rebootB":(reboot,"b"),**{f"fast{r}":(fast,r) for r in(100,300,500)},**{f"cong{r}":(cong,r) for r in(5,10,20,40,80,200,400)},**{f"congb{r}":(cong2,r) for r in(5,10,20,40,80,200,400)}}
def go(a): c,seed=a; f,*x=C[c]; return f(*x,seed)
if __name__=="__main__":
    n=int(sys.argv[3]); 
    with ProcessPoolExecutor(int(sys.argv[4]) if len(sys.argv)>4 else 2) as ex:
        for c in sys.argv[2].split(","):
            r=list(ex.map(go,[(c,i) for i in range(n)]))
            m=lambda i:st.mean(x[i] for x in r)
            k={t:round(st.mean(x[3][t] for x in r)) for t in("ogm","chal","resp","other","data")}
            print(f"{sys.argv[1][-9:]:9} {c:8} deliv {m(0):.3f} (min {min(x[0] for x in r):.2f}) wronghop {m(1):.3f} none {m(2):.3f} alarm {m(4):.1f}  bytes {k}",flush=True)
