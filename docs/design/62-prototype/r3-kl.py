import pickle,statistics as st
L=lambda v,c:pickle.load(open(f"/tmp/exp/{v}_{c}.pkl","rb"))
for c in("ryk","r2yk"):
    m=L("main",c)
    for v in("main","news","s2","s3","nb6","nb2","nb3"):
        try:r=L(v,c)
        except Exception: print("missing",v,c); continue
        ok=[i for i in range(len(r)) if r[i] and m[i]]; d=[100*(r[i][1]-m[i][1]) for i in ok]
        print(c,v,len(ok),"vs today %+.2f ±%.2f loops %d in %d runs"%(st.mean(d),1.96*st.pstdev(d)/len(d)**.5,sum(r[i][2] for i in ok),sum(1 for i in ok if r[i][2])))
