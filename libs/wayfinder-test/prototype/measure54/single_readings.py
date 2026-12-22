# Padded-challenge speed reading: small challenge, then padded one; difference of round trips.
import numpy as np
rng=np.random.default_rng(1); N=4000; L=1400; l=70
def queue(C,rho,buf,n,steps=6000):
    S=L*8/C; h=S/2; lam=rho/2
    W=np.zeros(n); out=np.empty((steps,n),np.float32); q=max(buf,3*S)
    for k in range(-600,steps):
        a=rng.poisson(lam,n)*S
        W=np.minimum(np.maximum(W-h,0)+a,q)
        if k>=0: out[k]=W
    return out,h
def rtt(C,kind,rho,buf,host):
    n=N; Q,h=queue(C,rho,buf,n) if rho else (None,1)
    idx=np.arange(n)
    def send(t,size):
        tx=size*8/C
        if Q is not None:
            t=t+Q[np.minimum((t/h).astype(int),len(Q)-1),idx]
        if kind=='serial': return t+tx+0.0005+rng.exponential(.0005,n)
        if kind=='slotted':      # own 1 slot of 4, 5 ms slots, starts at next own slot; burst rate 4C
            f=20e-3; s=5e-3; air=size*8/(4*C)
            ph=rng.uniform(0,f,n); full=np.floor(air/s); 
            return t+ph+full*f+(air-full*s)
        if kind=='wan': return t+tx+.03+rng.lognormal(np.log(.005),.8,n)
    def back(t):  # small answer, reverse queue empty; responder loop delay
        t=t+rng.exponential(host,n)+(rng.random(n)<.02)*.05
        if kind=='serial': return t+l*8/C+.0005+rng.exponential(.0005,n)
        if kind=='slotted': return t+rng.uniform(0,20e-3,n)+l*8/(4*C)
        return t+l*8/C+.03+rng.lognormal(np.log(.005),.8,n)
    r=np.empty((4,n),np.float32),np.empty((4,n),np.float32)
    for k in range(4):
        t0=rng.uniform(0,100*h if Q is not None else 1,n)
        a=back(send(t0,l)); b=back(send(a,L)); r[0][k]=a-t0; r[1][k]=b-a
    return r
bits=(L-l)*8
def cls(est): # kbit/s
    return np.where(est<20e3,0,np.where(est<2e6,1,2))
print("P(class S/M/F); single round | diff of minima over 4 rounds | large RTT alone, min of 4")
for kind in('serial','slotted','wan'):
  for rho,buf in((0,0),(.7,.3),(1.3,.3),(1.3,1.0)):
    for C in(10e3,50e3,300e3,1e6,5e6,30e6):
        s,b=rtt(C,kind,rho,buf,.0005)
        d1=bits/np.maximum(b[0]-s[0],1e-5); d4=bits/np.maximum(b.min(0)-s.min(0),1e-5); f=L*8/b.min(0)
        p=lambda e:' '.join(f"{(cls(e)==k).mean():4.2f}" for k in range(3))
        print(f"{kind:8} load {rho} buf {buf} {C/1e3:7.0f}k | {p(d1)} | {p(d4)} med {np.median(d4)/1e3:8.0f}k | {p(f)} med {np.median(f)/1e3:7.0f}k")
