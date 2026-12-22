# The proposed rule. Round = small challenge, then one padded to 1200 B; verdict on 4 rounds 1 s apart.
import numpy as np, sys
from concurrent.futures import ProcessPoolExecutor
L=1200; l=70; bits=(L-l)*8; N=3000
T_SLOW=bits/20e3; T_MED=bits/500e3        # extra time that says "below 20k", "below 500k"
def one(a):
    kind,rho,buf,C,seed=a; rng=np.random.default_rng(seed); n=N; idx=np.arange(n)
    S=1400*8/C
    if rho:
        h=max(S/2,5e-3) ; q=max(buf,3*S); steps=2500; burn=int(min(2500,max(300,3*q/(max(rho-1,.3)*h))))
        W=np.full(n,q if rho>1 else 0.); Q=np.empty((steps,n),np.float32)
        for k in range(-burn,steps):
            W=np.minimum(np.maximum(W-h,0)+rng.poisson(rho*h/S,n)*S,q)
            if k>=0:Q[k]=W
    def send(t,size):
        if rho: t=t+Q[np.minimum((t/h).astype(int),steps-1),idx]
        tx=size*8/C
        if kind=='wire': return t+tx+.0005+rng.exponential(.0005,n)
        if kind=='slot':
            air=tx/4; return t+rng.uniform(0,.02,n)+np.floor(air/.005)*.02+air%.005
        return t+tx+.03+rng.lognormal(np.log(.005),.8,n)
    def back(t):
        t=t+rng.exponential(.002,n)+(rng.random(n)<.02)*.05
        if kind=='wire': return t+l*8/C+.0005+rng.exponential(.0005,n)
        if kind=='slot': return t+rng.uniform(0,.02,n)+l*2/C
        return t+l*8/C+.03+rng.lognormal(np.log(.005),.8,n)
    s=np.empty((4,n));b=np.empty((4,n))
    for k in range(4):
        t0=rng.uniform(0,.2*steps*h,n) if rho else np.zeros(n)
        x=back(send(t0,l)); y=back(send(x,L)); s[k]=x-t0; b[k]=y-x
    s.sort(0);b.sort(0); d=b[0]-s[0]; e=(s[1]-s[0])+(b[1]-b[0])
    dn_s=d-e>=T_SLOW; dn_m=~dn_s&(d-e>=T_MED); up_f=d+e<=T_MED/2; up_m=~up_f&(d+e<=T_SLOW/2)
    naive=d>=T_SLOW
    single=(b[3]-s[3])
    return a,[x.mean() for x in (dn_s,dn_m,up_m,up_f)]
if __name__=='__main__':
    jobs=[(k,r,B,C,i) for i,(k,(r,B),C) in enumerate((k,rb,C) for k in('wire','slot','wan') for rb in((0,0),(.3,.3),(.7,.3),(1.3,.3),(1.3,1.)) for C in(5e3,10e3,15e3,50e3,100e3,300e3,1e6,5e6,30e6))]
    print("link load buf  rate | says Slow | says Medium | allows Medium | allows Fast | no verdict")
    with ProcessPoolExecutor() as ex:
        for a,r in ex.map(one,jobs): print(f"{a[0]:5}{a[1]:4} {a[2]:3} {a[3]/1e3:7.0f}k | "+" | ".join(f"{x:5.3f}" for x in r)+f" | {1-sum(r):5.3f}")
