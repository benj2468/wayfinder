import pickle,statistics as st
def L(v,s,sl):
    o=[]
    for a in(40,60): o+=pickle.load(open(f"/tmp/exp/pk_{v}_deep_{s}_{a}_{a+20}_{sl}.pkl","rb"))
    return o
for s,sl in((0,0),(20,0),(0,1)):
    try:m=L("main",s,sl)
    except Exception: continue
    for v in("main","news","s2","s3","f3","s2f3","s3f3","nb6","nb2","nb3"):
        try:r=L(v,s,sl)
        except Exception: continue
        sh=lambda x,k:100*x[1].get(k,0)/max(1,sum(x[1].values()))
        d=[sh(a,"delivered")-sh(b,"delivered") for a,b in zip(r,m)]
        print(s,"slow" if sl else "fast",v,"deliv %.1f vs today %+.2f ±%.2f"%(st.mean(sh(x,"delivered") for x in r),st.mean(d),1.96*st.stdev(d)/len(d)**.5),"loop %.3f notsent %.3f relaydrop %.3f changes %.0f"%tuple([st.mean(sh(x,k) for x in r) for k in("looped","not_sent","dropped_at_relay")]+[st.mean(x[2] for x in r)]))
