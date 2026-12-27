import sys; sys.argv=["x","/tmp/k/bsim","0","0"]
exec(open("jam.py").read().split('if __name__')[0])
K={"reactive":dict(reactive=True),"pulse":dict(pulse=r.JAMMED_REVOCATION_LORA_PULSE) if hasattr(r,"JAMMED_REVOCATION_LORA_PULSE") else None,"spread":dict(hopping="spread",reactive=True)}
def g(a):
    k,s=a; ns=dict(vars(r)); ns["SEED"]=s; exec(compile("from __future__ import annotations\n"+src,"x","exec"),ns)
    try: return ns["_jammed_revocation_run"](jam=True,lora=True,**K[k])
    except RuntimeError as e: return None
if __name__=="__main__":
    with ProcessPoolExecutor(4) as ex:
        for k in K:
            if K[k] is None: print(k,[n for n in dir(r) if "PULSE" in n]); continue
            v=[600 if x[0] is None else x[0] for x in ex.map(g,[(k,s) for s in range(1000)]) if x and not x[2]]
            print(k,len(v),"over 125 s",sum(x>125 for x in v),"over 600",sum(x==600 for x in v))
