"""python rescue.py LAYOUTINDEX SEED OFFSET (LOOPRULE)"""
import json,os,sys,dataclasses
sys.path[:0]=['/tmp/k/p_'+os.environ.get('WH','loop'),'/tmp/pydeps','/tmp/k/bsim/sim/src','/tmp/k/bsim/sim/scenarios']
import valley_rescue as v, wayfinder_py as wf
v.CALL_HZ=float(os.environ.get('HZ',v.CALL_HZ))
l=v.LAYOUTS[int(sys.argv[1])]; s=int(sys.argv[2]); o=int(sys.argv[3]) if len(sys.argv)>3 else 0
r=dataclasses.asdict(v.run_rescue(l,s,mac_seed=s+o)); D=getattr(wf,'PyDriver',None) or wf.Driver
r['rule']=int(os.environ.get('LOOPRULE',0)); r['off']=o; r['rep'],r['relay']=getattr(D,'loop_counts',lambda:(0,0))(); r['wh']=os.environ.get('WH','loop'); r['hz']=v.CALL_HZ; print(json.dumps(r),flush=True)
