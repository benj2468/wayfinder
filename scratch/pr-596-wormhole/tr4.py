# tr4.py <checkout> <hops> <seed>: next hops and paths to hq when the far radio hears hq and r1
import sys
from exp import *
hops=int(sys.argv[2]); ch=["hq",*(f"r{i}" for i in range(1,hops)),"field"]
s=mk(ch,[*path(ch,P()),pair("hq","eve_a",P()),pair("r1","eve_a",P()),pair("field","eve_b",P())],int(sys.argv[3]),["eve_a","eve_b"])
s.wormhole("eve_a","eve_b",passes=control_only,at_s=30.)
f=s.stream("field","hq",rate_hz=10.,start_s=30.,duration_s=300.); hq=s.mac("hq"); last=None;c=collections.Counter()
info=lambda n:[(str(s.node_for_mac(p.neighbor)),p.last_tq) for r in s.driver(n).originator_table() if r.originator==hq for p in r.paths]
nb=ch[-2]
for i in range(1200):
    t=30+i*.25; s.run(until_s=t); a=info("field"); b=info(nb); k=(s.next_hop("field","hq"),s.next_hop(nb,"hq"),str(sorted(a)),str(sorted(b)),alarms(s,"field"),alarms(s,nb))
    c[k[:4]]+=1
    if k!=last and t<75: print(t,"field->",k[0],a,"alarms",k[4],"|",nb,"->",k[1],b,"alarms",k[5])
    last=k
for k,v in c.most_common(5): print(v/1200,k)
