import sys
from exp import *
from wayfinder_sim.topology import shared_lan
try: from red_team import _swallow_then_silent,_carry_then_swallow
except ImportError: pass
from wayfinder_sim import forge
def hide(sim,names):
    kept={bytes.fromhex(str(sim.mac(n)).replace(":","")) for n in names}; o=slice(forge.LINK_HEADER_LEN+8,forge.LINK_HEADER_LEN+14)
    return lambda f: control_only(f) and (f[forge.LINK_HEADER_LEN]!=forge.PACKET_OGM or f[o] in kept)
def both(a,b): return lambda f:all([a(f),b(f)])
def atk(k,vic,mode,seed,T=300):
    ch=["hq","r1","r2","r3","field"]; cl=[f"c{i}" for i in range(k-1)]; vs=["field","r3","r2"][:vic]
    links=[*path(ch,P()),*shared_lan(["hq",*cl,"eve_a"],P()),*(pair(v,"eve_b",P()) for v in vs)]
    s=mk([*ch,*cl],links,seed,["eve_a","eve_b"])
    h=hide(s,["hq",*vs,*(cl if "all" in mode else [])])
    p={"plain":lambda:control_only,"hide":lambda:h,"hideall":lambda:h,"silent":lambda:_swallow_then_silent(26.)(s),"hidesilent":lambda:both(h,_swallow_then_silent(26.)(s)),
       "turns":lambda:_carry_then_swallow(17.)(s)}[mode]()
    s.wormhole("eve_a","eve_b",passes=p,at_s=30.)
    f=s.stream("field","hq",rate_hz=10.,start_s=30.,duration_s=float(T))
    s.run(until_s=30+T+1.)
    return f.delivery_ratio(),f.delivery_ratio(start_s=30+.75*T),0,s.ctl,alarms(s,"field")
def honest(kind,seed,T=300):
    if kind.startswith("grid"):
        loss=float(kind[4:])/100; N=[f"{i}{j}" for i in range(3) for j in range(3)]
        links=[pair(f"{i}{j}",f"{i+a}{j+b}",L(loss)) for i in range(3) for j in range(3) for a,b in((0,1),(1,0)) if i+a<3 and j+b<3]
        src=[n for n in N if n!="00"]; dst="00"
    elif kind=="ringout":   # x behind a; a's direct link to d drops out; long clean way round
        N=list("xaydz"); links=[pair("x","a",P()),pair("a","d",Up(60,40)),pair("x","y",P()),pair("y","z",P()),pair("z","d",P())]; src=["x","a"]; dst="d"
    elif kind=="ringlossy":
        N=list("xaydz"); links=[pair("x","a",P()),pair("a","d",L(.75)),pair("x","y",L(.3)),pair("y","z",L(.3)),pair("z","d",L(.3))]; src=["x","a"]; dst="d"
    elif kind=="behind":    # everything behind one poor sole link
        N=list("wxabd"); links=[pair("w","x",P()),pair("x","a",P()),pair("w","a",P()),pair("a","b",L(.7)),pair("b","d",P())]; src=["w","x","a"]; dst="d"
    s=mk(N,links,seed); fs=[s.stream(n,dst,rate_hz=5.,start_s=20.,duration_s=float(T)) for n in src]; s.run(until_s=20+T+1.)
    r=[f.delivery_ratio() for f in fs]; return st.mean(r),min(r),0,s.ctl,sum(alarms(s,n) for n in N)
def go(a): return honest(*a[1:]) if a[0]=="h" else atk(*a[1:])
if __name__=="__main__":
    n=int(sys.argv[3]); js=[]
    if sys.argv[2]=="h": js=[("h",k) for k in("grid30","grid50","grid65","ringout","ringlossy","behind")]
    else: js=[("a",k,v,m) for m in(sys.argv[5].split(",")) for k,v in((1,1),(1,2),(1,3),(6,2),(6,3)) if not(m=="hideall" and k==1)]
    with ProcessPoolExecutor(int(sys.argv[4])) as ex:
        rs=list(ex.map(go,[(*j,s) for j in js for s in range(n)]))
    for i,j in enumerate(js):
        r=rs[i*n:i*n+n]; m=lambda q:st.mean(x[q] for x in r); c=lambda *t:round(st.mean(sum(x[3][u] for u in t) for x in r)/1000)
        print(f"{sys.argv[1][-9:]} {j[1:]!s:28} deliv {m(0):.3f} late/worst {m(1):.3f} [{min(x[1] for x in r):.2f}] alarms {m(4):.1f} control kB {c('ogm','chal','resp','other')} data kB {c('data')}")
