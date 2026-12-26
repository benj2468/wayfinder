from two import *
def r(a):
    seed,vic,fg=a; s=build(seed,vic,fg); f=s.stream("field","hq",rate_hz=10.,start_s=30.,duration_s=300.); s.run(until_s=331.)
    return f.delivery_ratio(),f.delivery_ratio(start_s=255.)
if __name__=="__main__":
    with ProcessPoolExecutor(int(sys.argv[2])) as ex:
        for v,fg in((1,False),(2,False),(3,False),(1,True)):
            x=list(ex.map(r,[(s,v,fg) for s in range(10)])); print(sys.argv[1][-7:],"heard by",v,"forged" if fg else "",f"deliv {st.mean(i[0] for i in x):.3f} [{min(i[0] for i in x):.2f}-{max(i[0] for i in x):.2f}] last quarter {st.mean(i[1] for i in x):.3f}")
