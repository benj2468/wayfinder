import pickle,statistics as st
V=["main","l484","fade484","grad","gradre"]
L=lambda v,c:pickle.load(open(f"{v}_{c}.pkl","rb"))
for c in ("j2","j35"):
    for v in V:
        r=[[o for o in x if o>.25] for x in L(v,c)]; o=sorted(y for x in r for y in x)
        print(c,v,"runs with outage %.1f%%"%(100*sum(map(bool,r))/len(r)), "n",len(o), "median %.1f p90 %.1f max %.1f"%(st.median(o),o[int(.9*len(o))],o[-1]) if o else "")
for c in ("ry","rm","r2y","r2m"):
    m=L("main",c)
    for v in V:
        r=L(v,c); ok=[i for i in range(len(m)) if m[i] and r[i]]
        t=sorted(r[i][0] if r[i][0] is not None else 260 for i in ok); d=[r[i][1]-m[i][1] for i in ok]
        print(c,v,len(ok),"restored med %.1f p90 %.1f"%(st.median(t),t[int(.9*len(t))]),"deliv %.3f diff %+.3f ±%.3f loops %d"%(st.mean(r[i][1] for i in ok),st.mean(d),1.96*st.pstdev(d)/len(d)**.5,sum(r[i][2] for i in ok)))
