import collections
st=sim._states; b0=bytes(st['n0'].mac.bytes); X=[]
tr=sim._transmit
def tx(link,src,frame,air,exchange=None,*,is_ack=False):
    X.append((sim.env.now,sim.env.now+air,src,'ack' if is_ack else (frame[14],len(frame)),bytes(frame[14:30]),bytes(frame[:6])==b'\xff'*6)); return tr(link,src,frame,air,exchange,is_ack=is_ack)
sim._transmit=tx
got=collections.defaultdict(set); pr=sim._push_rx
def rx(d,i,fr,me):
    p=bytes(fr[14:30])
    if p[0]==1 and bytes(fr[6:12])==b0 and bytes(fr[:6])==b'\xff'*6: got[p].add(d.node.name)
    return pr(d,i,fr,me)
sim._push_rx=rx
import atexit
def end():
    N=[x for x in X if x[2]=='n0' and x[4] and x[4][0]==1 and x[5]]
    ok=sum(1 for x in N if got[x[4]]); print('n0 adverts',len(N),'heard by someone',ok,file=sys.stderr)
    for x in N:
        if x[0]>20000 and b0 in x[4]:
            ov=[(round((y[0]-x[0]),3),round(y[1]-y[0],3),y[2],y[3]) for y in X if y is not x and y[0]<x[1] and y[1]>x[0]]
            print(f'{x[0]/1000:.4f} air {x[1]-x[0]:.3f} heard {sorted(got[x[4]])} overlaps {ov}',file=sys.stderr)
atexit.register(end)
