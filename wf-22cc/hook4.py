import atexit,collections
snap={}
M={n:sim.mac(n) for n in names}; inv={bytes(M[n].bytes):n for n in names}
def probe(*a):
    t=int(sim.env.now/1000); s={}
    for n in names[1:]:
        try:
            nh=sim.next_hop(n,names[0]); d=sim.driver(n)
            s[n]=(nh, d.neighbor_cert(M[names[0]]) is not None, d.proof_current(M[nh]) if nh else None)
        except Exception as e: s[n]=('ERR '+repr(e)[:60],None,None)
    snap[t]=s
_orig=sim.run
def run(until_s,**k):
    t=sim.env.now/1000
    while t<until_s:
        t=min(t+1,until_s); _orig(until_s=t,**k); 
        if t>=50: probe()
sim.run=run
def end():
    lost=collections.defaultdict(list)
    for f in sink:
        for q,ts in f.sent:
            if q not in f.received: lost[int(ts)].append(f.src)
    for t in sorted(snap):
        s=snap[t]; hop=collections.Counter(v[0] for v in s.values())
        loops=set()
        for n in s:
            p=[n]; 
            while p[-1]!=names[0] and p[-1] in s and s[p[-1]][0] and len(p)<40:
                p.append(s[p[-1]][0])
                if p[-1] in p[:-1]: loops.add(tuple(sorted(set(p[p.index(p[-1]):])))); break
        print(t,'lost',len(lost[t]),'hops',dict(hop.most_common(6)),'loops',sorted(loops),'cert',sum(bool(v[1]) for v in s.values()),'unproven',sorted(n for n,v in s.items() if v[0] and not v[2])[:8],file=sys.stderr)
atexit.register(end)
