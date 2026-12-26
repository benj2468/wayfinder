import sys
from exp import *
import v2x
def run(a):
    loss,rate,seed=a; T=600
    N=list("wxabd"); links=[pair("w","x",P()),pair("x","a",P()),pair("w","a",P()),pair("a","b",L(loss) if loss<1 else Up(*{1:(60,40),2:(60,55),3:(120,100),4:(300,270),5:(60,50),6:(30,27)}[loss])),pair("b","d",P())]
    s=mk(N,links,seed); by=collections.Counter(); o=s._send_on
    def f(link,name,iface,frame):
        if frame[14] in(3,4,15,17): by[name+">"+str(link.name)]+=1
        o(link,name,iface,frame)
    s._send_on=f
    fs=[s.stream(n,"d",rate_hz=rate,start_s=20.,duration_s=float(T)) for n in "wxa"]; s.run(until_s=621.)
    air=sum(s.ctl.values())
    return st.mean(f.delivery_ratio() for f in fs),s.ctl["data"],air,by["b>b-d"],by["w>w-x"]+by["x>w-x"]
if __name__=="__main__":
    n=int(sys.argv[2])
    with ProcessPoolExecutor(int(sys.argv[3])) as ex:
        for loss in eval(sys.argv[4]):
            r=list(ex.map(run,[(loss,5.,s) for s in range(n)])); d=[x[1]/1000 for x in r]; se=st.stdev(d)/n**.5
            print(f"{sys.argv[1][-9:]} loss {loss} deliv {st.mean(x[0] for x in r):.3f} data kB {st.mean(d):.0f} ±{se:.0f} max {max(d):.0f} median {st.median(d):.0f} | all kB {st.mean(x[2] for x in r)/1000:.0f} | w-x data frames {st.mean(x[4] for x in r):.0f}")
