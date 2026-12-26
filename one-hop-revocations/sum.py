import json, sys, collections, statistics as st
G = collections.defaultdict(list)
keys = sys.argv[2].split(",")
for f in sys.argv[1].split(","):
    for l in open(f):
        r = json.loads(l)
        if "err" in r: E = globals().setdefault("E", []); E.append(l[:160]); continue
        G[tuple(r.get(k) for k in keys)].append(r)
rad = (sys.argv[3] if len(sys.argv) > 3 else "802.15.4,ble_ext,wifi1M,lora_sf7").split(",")
print(*keys, "n | missedpairs% runs_not_all medT p95T | radio: quiet/flood/after ms per node-second")
for k, v in sorted(G.items(), key=lambda x: str(x[0])):
    ts = sorted(r["all_t"] if r["all_t"] is not None else 9e9 for r in v); n = len(v)
    p = lambda q: ts[min(n - 1, int(q * n))]
    f = lambda x: "never" if x > 1e8 else f"{x:.1f}"
    a = "  ".join(f"{m}:" + "/".join(f"{1e3 * st.mean(r[ph][m] for r in v):.2f}" for ph in ("quiet", "flood", "after")) for m in rad)
    print(*k, n, "|", f"{100 * (1 - st.mean(r['learnt'] for r in v)):.2f}", sum(r["all_t"] is None for r in v), f(p(.5)), f(p(.95)), f"hold={st.mean(r['holds'] for r in v):.2f} ev={st.mean(r['evict'] for r in v):.0f} over={st.mean(r['over'] for r in v):.0f}", "|", a)

if "E" in globals(): print("ERRORS", len(E), E[0])
