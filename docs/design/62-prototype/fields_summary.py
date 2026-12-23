import pickle,glob,random,statistics as st
def L(v,f,s,ka):
    o=[]
    for r in ("0_20","20_40"):
        try:o+=pickle.load(open(f"/tmp/exp/mob_{v}_{f}_{s}_{r}_{ka}.pkl","rb"))
        except FileNotFoundError: return None
    return o
for ka,vs in ((0,("main","l484","news")),(500,("main","news","newska"))):
  for f in ("default","deep"):
    for s in (0,20):
      m=L("main",f,s,ka)
      for v in vs:
        r=L(v,f,s,ka)
        if not r or not m: continue
        T=sum(sum(x[1].values()) for x in r); sh=lambda k:100*sum(x[1][k] for x in r)/T
        w=lambda x:100*x[1]["working"]/max(1,sum(x[1].values()))
        d=[w(a)-w(b) for a,b in zip(r,m)]
        print(ka,f,s,v,"working %.2f noroute %.2f loop %.3f gone %.2f dead %.3f | paired %+.2f ±%.2f fps %.2f"%(sh("working"),sh("no_route"),sh("loop"),sh("gone_link"),sh("dead_end"),st.mean(d),1.96*st.stdev(d)/len(d)**.5,st.mean(x[2] for x in r)))
