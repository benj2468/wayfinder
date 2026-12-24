import random
def run(ours,theirs,lost,heard,n=20000):
    exp_m=exp_a=0
    for s in range(n):
        r=random.Random(s*1000+heard*10+lost); I=1.0; g=[]
        for _ in range(heard+lost):
            g.append(r.uniform(I/2,I)); I=min(2*I,theirs)
        est=0
        for x in g[:heard-1]: est=x if est==0 else max(est*7/8,x)
        wait=sum(g[heard-1:])
        e=est or ours
        ramp=sum(min(k*e,ours) for k in(4,8,16))
        exp_m+=wait>6*e; exp_a+=wait>max(6*e,ramp)
    return 100*exp_m/n,100*exp_a/n
for ours,theirs in((128,128),(32,128)):
    print("ours",ours,"theirs",theirs)
    for lost in(0,1,2,3):
        print("  lost",lost," ".join("h%d %.1f/%.1f"%((h,)+run(ours,theirs,lost,h)) for h in range(2,13)))
