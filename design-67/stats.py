import json,sys
from statistics import mean,stdev
G={}
for l in open(sys.argv[1]):
    d=json.loads(l); G.setdefault((d['event'],d['arm'],*(f"{k}={d[k]}" for k in ('spec','cap','hint','refute','guard','bytes') if k in d)),[]).append(d)
def st(v): return f"{mean(v):.1f} ±{stdev(v)/len(v)**.5:.1f}"
for k,g in sorted(G.items(),key=str):
    print(*k,'n',len(g),'| up',st([d['up'] for d in g]),'down',st([d['down'] for d in g]),'| after up',st([mean(x for x in d['after'] if x is not None) for d in g]),'down',st([d['after_down'] for d in g]),'| hit',[round(mean(d['hit_after'][i] for d in g)) for i in range(5)],'notices',mean(d['notices'] for d in g),'masters',[d.get('masters_end') for d in g if 'masters_end' in d],'near/far',[(d['near'],d['far']) for d in g if 'far' in d])
