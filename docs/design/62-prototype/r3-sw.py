import pickle,statistics as st,os
L=lambda v,c:pickle.load(open(f"/tmp/exp/{v}_{c}.pkl","rb"))
V=["main","l484","s2","s3","s4","news","s8","f3","f4","f8"]
for c in("ry","r2m","r4"):
    B=L("news",c)
    for v in V:
        try:r=L(v,c)
        except Exception: continue
        ok=[i for i in range(len(r)) if r[i] and B[i]]; d=[100*(r[i][1]-B[i][1]) for i in ok]
        t=sorted(r[i][0] if r[i][0] is not None else 260 for i in ok)
        print(c,v,len(ok),"vs6 %+.2f ±%.2f med %.1f p90 %.1f loops %d"%(st.mean(d),1.96*st.pstdev(d)/len(d)**.5,st.median(t),t[int(.9*len(t))],sum(r[i][2] for i in ok)))
for c in("j35","j5"):
    for v in V:
        try:r=[[o for o in x if o>.25] for x in L(v,c)]
        except Exception: continue
        print(c,v,"outage runs %.1f%% s/run %.2f"%(100*sum(map(bool,r))/len(r),sum(map(sum,r))/len(r)))
def M(v,s):
    o=[]
    for a in(0,20):o+=pickle.load(open(f"/tmp/exp/mob_{v}_deep_{s}_{a}_{a+20}_0.pkl","rb"))
    return o
w=lambda x:100*x[1]["working"]/max(1,sum(x[1].values()))
for s in(0,20):
    B=M("news",s)
    for v in V:
        try:r=M(v,s)
        except Exception: continue
        d=[w(a)-w(b) for a,b in zip(r,B)];T=sum(sum(x[1].values()) for x in r)
        print("deep",s,v,"vs6 %+.2f ±%.2f loop %.3f noroute %.3f"%(st.mean(d),1.96*st.stdev(d)/len(d)**.5,100*sum(x[1]["loop"] for x in r)/T,100*sum(x[1]["no_route"] for x in r)/T))
