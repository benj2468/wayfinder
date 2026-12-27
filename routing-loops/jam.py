# jam.py <checkout> <seeds> <first seed>: seconds after the jam ends until the victim holds the revocation (reactive jammer, LoRa)
import sys; sys.path.insert(0,sys.argv[1]+"/sim/scenarios")
import inspect,statistics as st, red_team as r
from concurrent.futures import ProcessPoolExecutor
src=inspect.getsource(r._jammed_revocation_run)
assert "seed=0)" in src
a='    sim.run(until_s=jam_end_s + 125.0)\n'; assert a in src
src=src.replace("seed=0)","seed=SEED)").replace(a,'''    learnt = None
    for i in range(300):
        sim.run(until_s=jam_end_s + 2.0*(i+1))
        if sim.knows_revoked("victim","rogue"):
            learnt = 2*(i+1); break
    return learnt, sim.knows_revoked("field","rogue"), victim_knew_at_jam_end
''')
def go(a):
    s,j=a; ns=dict(vars(r)); ns["SEED"]=s; exec(compile("from __future__ import annotations\n"+src,"x","exec"),ns)
    try: return ns["_jammed_revocation_run"](jam=j,lora=True,reactive=j)
    except RuntimeError as e: return str(e)[:60]
if __name__=="__main__":
    n=int(sys.argv[2]); OFF=int(sys.argv[3])
    with ProcessPoolExecutor(4) as ex:
        v=list(ex.map(go,[(s,True) for s in range(OFF,OFF+n)]))
    x=sorted((600 if a[0] is None else a[0]) for a in v if not isinstance(a,str) and not a[2])
    print(sys.argv[1][-3:],"n",len(x),"median",st.median(x),"max",x[-1],"over 125 s:",sum(a>125 for a in x),"never in 600 s:",sum(a==600 for a in x),"skipped",n-len(x)); print(v)
