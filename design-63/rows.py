"""How often HQ's row is dropped for room: rows.py rule seed warm memory."""
import subprocess,sys,json,os,collections
pol,seed,warm,mem=sys.argv[1:5]
p=subprocess.run([sys.executable,os.path.join(os.path.dirname(os.path.abspath(__file__)),"run.py"),"hq",pol,"32",mem,"40",seed],capture_output=True,text=True,env={**os.environ,"WF_LOG":"1","WARM":warm})
d=json.loads(p.stdout)
hq=[l for l in p.stderr.splitlines() if l.startswith('hq')][0]
w=float(warm)*1000; pre=collections.Counter(); post=collections.Counter(); tot=0; nodes=collections.Counter()
import re
m=re.search(r"([0-9a-f]{2}(:[0-9a-f]{2}){5})",hq); h=m.group(1) if m else hq
for l in p.stderr.splitlines():
    if not l.startswith("evict"): continue
    _,t,me,v,i=l.split(); t=int(re.search(r"\d+",t).group()); i=int(i)
    if t>=w: tot+=1
    if v==h:
        b="never" if i==255 else "used" if i<1 else "idle1+"
        (post if t>=w else pre)[b]+=1
        if t>=w: nodes[me]+=1
print(json.dumps(dict(pol=int(pol),seed=int(seed),warm=int(warm),mem=int(mem),to=d["to"],frm=d["from"],fps=d["fps"],all=tot,hq_pre=dict(pre),hq_post=dict(post),nodes=len(nodes),h=h)))
