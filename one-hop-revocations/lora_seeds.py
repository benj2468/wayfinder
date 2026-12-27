import sys,dataclasses,multiprocessing as mp,json
sys.path.insert(0,'/tmp/k/s4/sim')
from scenarios import red_team as R
O=R.Simulation
def go(a):
    cr,seed=a
    R.Simulation=lambda *x,**k: O(*x,**{**k,"seed":seed})
    try: r=R._jammed_revocation_run(jam=False,lora=True,phy=dataclasses.replace(R.JAMMED_REVOCATION_LORA_PHY,cr=cr))
    except RuntimeError as e: return cr,seed,None,None
    return cr,seed,r["field_knows"],r["victim_knows"]
if __name__=="__main__":
    with mp.Pool(4) as p: out=p.map(go,[(c,s) for c in(1,3,4) for s in range(int(sys.argv[1]))],chunksize=4)
    for c in(1,3,4):
        o=[x for x in out if x[0]==c]; print("cr",c,"n",len(o),"field missed",[x[1] for x in o if x[2] is False],"victim missed",[x[1] for x in o if x[3] is False],"not converged",sum(x[2] is None for x in o))
