import sys
from exp import *
from wayfinder_sim.topology import shared_lan
def build(seed,vic,forged=False):
    ch=["hq","r1","r2","r3","field"]; vs=["field","r3","r2"][:vic]
    links=[*path(ch,P()),*shared_lan(["hq","eve_a"],P()),*(pair(v,"eve_b",P()) for v in vs)]
    s=mk(ch,links,seed,["eve_a","eve_b"]); hq=bytes.fromhex(str(s.mac("hq")).replace(":","")); r3=bytes.fromhex(str(s.mac("r3")).replace(":",""))
    def p(f):
        if forged and f[14]==1 and f[22:28]==hq and f[6:12]==hq:
            g=bytearray(f); g[6:12]=r3; g[14+15]=0; g[14+2]=f[16]-3
            s.inject("eve_b",bytes(g),at_s=s.env.now/1000)
        return control_only(f)
    s.wormhole("eve_a","eve_b",passes=p,at_s=30.); return s
if __name__=="__main__":
    s=build(int(sys.argv[2]),int(sys.argv[3])); last=None; d=s.driver("field")
    s.stream("field","hq",rate_hz=10.,start_s=30.,duration_s=300.)
    def info(n):
        dr=s.driver(n); r=[r for r in dr.originator_table() if r.originator==s.mac("hq")]
        return s.next_hop(n,"hq"),[(s.node_for_mac(p.neighbor),p.last_tq) for x in r for p in x.paths],alarms(s,n)
    c=collections.Counter()
    for i in range(1200):
        s.run(until_s=30+i*.25); h=tuple(s.next_hop(n,"hq") for n in("field","r3","r2","r1")); c[h]+=1
        if i>1000 and h!=last: print(30+i*.25,h,"field",info("field"),"r3",info("r3"))
        last=h
    print(c.most_common(6))
