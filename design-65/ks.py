import json,sys,statistics as st
from collections import defaultdict
for f in sys.argv[1:]:
    g=defaultdict(list)
    for l in open(f):
        r=json.loads(l); g[r['boot'],r['blocks'],int(r['cap']),int(r['keys'])].append(r)
    print(f)
    for k,v in sorted(g.items()): print(k,len(v),*(f"{c}={st.mean(r[c] for r in v):.1f}[{min(r[c] for r in v):.0f}-{max(r[c] for r in v):.0f}]" for c in('local','to_hq','from_hq') if c in v[0]))
