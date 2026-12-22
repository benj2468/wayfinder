# How often the learned speed changes, and how soon, as a link's rate moves (design 54 section 4).
import numpy as np, math
bits=1130*8; TS=bits/20e3; TM=bits/500e3; l=70
def rnd(g,C,kind):
    host=lambda:g.exponential(.002)+(g.random()<.02)*.05
    def leg(sz):
        if kind=='wire': return sz*8/C+.0005+g.exponential(.0005)
        a=sz*2/C; return g.uniform(0,.02)+math.floor(a/.005)*.02+a%.005
    s=leg(l)+host()+leg(l); b=leg(1200)+host()+leg(l); return s,b
def verdict(R,cur):
    s=sorted(r[0] for r in R); b=sorted(r[1] for r in R); d=b[0]-s[0]; e=s[1]-s[0]+b[1]-b[0]
    if d-e>=TS: return 0
    if d-e>=TM: c=1
    elif d+e<=TM/2: c=2
    else: c=None
    if cur==0: # leave Slow only with margin
        if d+e<=TS/2: return c or 1 if c!=2 else 2
        return 0
    if cur==1: return 2 if c==2 else 1
    return 1 if c==1 else 2
def run(g,rate,T,kind,hyst=True,hold=False):
    t=g.uniform(0,30); cur=2; ch=[]; wait=30; until=0; last=-1e9
    while t<T:
        s,b=rnd(g,rate(t),kind); d=b-s
        c1=0 if d>=TS else 1 if d>=TM else 2
        t+=s+b
        if c1!=cur:
            R=[(s,b)]
            for _ in range(3):
                t+=1; r=rnd(g,rate(t),kind); t+=sum(r); R.append(r)
            v=verdict(R,cur) if hyst else c1
            if v>cur and hold and hyst and t<until: v=cur
            if v<cur:
                wait=min(wait*2,960) if t-last<1800 else 30
                until=t+wait; last=t
            if v!=cur: ch.append((t,cur,v)); cur=v
        t+=30*g.uniform(.9,1.1)
    return ch
g=np.random.default_rng(3)
for kind in('wire','slot'):
    # drives away and back: 20M -> 8k at 300 s -> 20M, log-linear
    f=lambda t: 10**(np.interp(t,[0,300,600],[math.log10(20e6),math.log10(8e3),math.log10(20e6)]))
    tc=lambda c:[t for t in np.arange(0,600,.5) if f(t)<c]
    x=[run(g,f,700,kind) for _ in range(2000)]
    print(kind,'sweep: changes/run',np.mean([len(c) for c in x]),'runs with exactly one spell of Slow',np.mean([sum(v==0 for _,_,v in c)==1 for c in x]))
    dn=[next((t for t,_,v in c if v==0),np.nan) for c in x]; up=[next((t for t,a,_ in c if a==0),np.nan) for c in x]
    print('  below 20k from',tc(20e3)[0],'to',tc(20e3)[-1],' to Slow median/p95',np.nanpercentile(dn,[50,95]).round(),' left Slow',np.nanpercentile(up,[50,95]).round())
    # sudden step
    x=[run(g,lambda t:20e6 if t<100 else 8e3,400,kind) for _ in range(2000)]
    print('  step to 8k: delay median/p95',np.nanpercentile([next((t for t,_,v in c if v==0),np.nan)-100 for c in x],[50,95]).round())
    for m in(20e3,30e3,500e3,5e6,20e6):
      for sd in(.0,.5):
        fades={}
        def r(t,k=[0]):
            b=int(t//10); 
            if b not in fades: fades[b]=m*math.exp(g.normal(0,sd))
            return fades[b]
        n=[];n2=[];n3=[]
        for _ in range(60): fades.clear(); n.append(len(run(g,r,3600,kind)))
        for _ in range(60): fades.clear(); n2.append(len(run(g,r,3600,kind,False)))
        for _ in range(60): fades.clear(); n3.append(len(run(g,r,3600,kind,True,True)))
        print(f'  hover {m/1e3:.0f}k fade sd {sd}: changes/hour {np.mean(n):.1f}, with growing hold {np.mean(n3):.1f}, single reading {np.mean(n2):.1f}')
