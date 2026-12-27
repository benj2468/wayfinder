import json,collections,statistics as st
R=collections.defaultdict(dict)
lines=[json.loads(l) for l in open('out.jsonl')]
for x in lines: R[(x['seed'],x['off'],x['ka'],x['flow'])][x['wh']]=x
P=[v for v in R.values() if len(v)==2]
def rep(n,Q):
    L=lambda w:sum(v[w]['fates']['looped'] for v in Q); D=lambda w:100*st.mean(v[w]['del_'] for v in Q); F=lambda w:sum(v[w]['frames'] for v in Q)
    d=[100*(v['wk1']['del_']-v['wk0']['del_']) for v in Q]
    print(n,len(Q),'loops',L('wk0'),L('wk1'),'worst',max(v['wk0']['fates']['looped'] for v in Q),max(v['wk1']['fates']['looped'] for v in Q),'del %.1f %.1f diff %.2f±%.2f'%(D('wk0'),D('wk1'),st.mean(d),1.96*st.stdev(d)/len(d)**.5),'frames',F('wk0'),F('wk1'), 'runs>=5 loops',sum(v['wk0']['fates']['looped']>=5 for v in Q),sum(v['wk1']['fates']['looped']>=5 for v in Q))
rep('all',P)
for k in (None,250): rep(k,[v for v in P if v['wk0']['ka']==k])
rep('looping on main',[v for v in P if v['wk0']['fates']['looped']])
print('worst after',sorted(((v['wk1']['fates']['looped'],v['wk0']['fates']['looped'],v['wk1']['del_'],v['wk1']['seed'],v['wk1']['off'],v['wk1']['ka'],v['wk1']['flow']) for v in P),key=lambda t:-t[0])[:8])
