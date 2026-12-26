import sys
from exp import *
best=None
import loop
loss=.7
with ProcessPoolExecutor(4) as ex: r=list(ex.map(loop.run,[(loss,5.,s) for s in range(20)]))
seed=max(range(20),key=lambda i:r[i][4]); print("seed",seed,"frames",r[seed][4], "seeds with >500 loop frames",sum(x[4]>500 for x in r))
N=list("wxabd"); links=[pair("w","x",P()),pair("x","a",P()),pair("w","a",P()),pair("a","b",L(loss)),pair("b","d",P())]
s=mk(N,links,seed); by=collections.Counter(); o=s._send_on
def f(link,name,iface,frame):
    if frame[14] in(3,4,15,17): by[str(link.name)]+=1
    o(link,name,iface,frame)
s._send_on=f
for n in "wxa": s.stream(n,"d",rate_hz=5.,start_s=20.,duration_s=300.)
last=None;loopt=0
for i in range(1200):
    s.run(until_s=20+i*.25); h={n:s.next_hop(n,"d") for n in "wxa"}; tq={n:s.tq_to(n,"d") for n in "wxa"}
    cur=(tuple(h.values()),alarms(s,"a")); 
    lo=(h["a"] in("w","x")) ; loopt+=lo*.25
    if lo and cur!=last: print(20+i*.25,h,tq,"alarm at a",cur[1],"w-x frames",by["w-x"])
    last=cur
print("seconds a routes back through w/x:",loopt)
