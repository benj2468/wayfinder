import json,sys,statistics as st
from collections import defaultdict
g=defaultdict(list)
for f in sys.argv[1:]:
    for l in open(f):
        r=json.loads(l); g[(r['kill'],r['blocks'],r['cap'],r['arm'],r.get('small',0),r.get('sc',''),r.get('far_hz',.5))].append(r)
for k,v in sorted(g.items(),key=str):
    m=lambda c:(lambda x:f"{st.mean(x):7.1f}[{min(x):.0f}-{max(x):.0f}]" if x else "-")([r[c] for r in v if r.get(c) is not None])
    print(k,len(v),*(f"{c}={m(c)}" for c in("local","far","to_hq","from_hq","far_ms","adv_fps","adv_Bps","busy_adv","busy_all","table","wall")))
    if k[0]: print("    across",[round(st.mean(x)) for x in zip(*(r['across'] for r in v))])
