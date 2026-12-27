# rnd.py <checkout> <shapes> <procs>: random paths of 3-16 hops, each radio hearing its end plus up to three relays
import sys,random
sys.argv=[sys.argv[0],sys.argv[1],"place",*sys.argv[2:]]
from r4 import *
def shape(i):
    g=random.Random(7000+i); h=g.randint(3,16); rs=[f"r{k}" for k in range(1,h)]
    far=g.sample(rs,min(len(rs),g.randint(0,3))); near=[x for x in g.sample(rs,min(len(rs),g.randint(0,3))) if x not in far]
    return (tuple(["field",*near]),h,0,("far","hq",*far),0,i)
if __name__=="__main__":
    n=int(sys.argv[3]); js=[shape(i) for i in range(n)]
    with ProcessPoolExecutor(int(sys.argv[4])) as ex: rs=list(ex.map(attack,js))
    def row(t,sel):
        x=[r for j,r in zip(js,rs) if sel(j)]
        if x: print(f"{sys.argv[1][-5:]} {t:34} n={len(x)} deliv {st.mean(a[0] for a in x):.3f} last q {st.mean(a[1] for a in x):.3f} last q<.8: {sum(a[1]<.8 for a in x)} <.05: {sum(a[1]<.05 for a in x)} control kB {st.mean(a[2] for a in x):.0f}")
    both=lambda j:len(j[0])>1 and len(j[3])>2
    row("all",lambda j:1); row("only one radio hears relays",lambda j:not both(j)); row("both, under 8 hops",lambda j:both(j) and j[1]<8); row("both, 8+ hops",lambda j:both(j) and j[1]>=8)
