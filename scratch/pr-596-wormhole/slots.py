import sys
from exp import *
def one(a):
    k,seed,T,cut=a
    ch=["hq","r1","r2","r3","field"]; cl=[f"c{i}" for i in range(k)]
    links=[*path(ch,P()),Link(("hq",*cl,"eve_a"),P()),pair("field","eve_b",P())]
    s=mk([*ch,*cl],links,seed,["eve_a","eve_b"]); s.wormhole("eve_a","eve_b",passes=control_only,at_s=30.)
    f=s.stream("field","hq",rate_hz=10.,start_s=30.,duration_s=float(T)); f2=s.stream("field","hq",rate_hz=1.,start_s=30.+T*.75,duration_s=T*.25)
    n=0;hold=0;none=0
    d=s.driver("field"); r3in=0; mine=s.mac("hq"); r3=s.mac("r3")
    for i in range(int(T*2)):
        s.run(until_s=30+i*.5); h=s.next_hop("field","hq"); hold+= h not in("r3",None); none+=h is None
        rec=[r for r in d.originator_table() if r.originator==mine]
        r3in+=any(p.neighbor==r3 for r in rec for p in r.paths); n+=1
    return k+1,f.delivery_ratio(),hold/n,none/n,r3in/n,f2.delivery_ratio()
if __name__=="__main__":
    T=int(sys.argv[2]); ks=[int(x) for x in sys.argv[3].split(",")]; N=int(sys.argv[4])
    with ProcessPoolExecutor(int(sys.argv[5])) as ex:
        js=[(k,s,T,0) for k in ks for s in range(N)]
        rs=list(ex.map(one,js))
    for k in ks:
        r=[x for x in rs if x[0]==k+1]
        print(f"{sys.argv[1][-9:]} repeated={k+1:2} T={T} delivered {st.mean(x[1] for x in r):.3f} [{min(x[1] for x in r):.2f}-{max(x[1] for x in r):.2f}] tunnel holds {st.mean(x[2] for x in r):.3f} none {st.mean(x[3] for x in r):.3f} r3-in-record {st.mean(x[4] for x in r):.3f} last-quarter deliv {st.mean(x[5] for x in r):.3f}")
