import json, sys, statistics as st
def load(p): return {r["seed"]: r for r in json.load(open(p))["rows"]}
a, b = load(sys.argv[1]), load(sys.argv[2])
seeds = sorted(set(a) & set(b))
def summ(d, name):
    rs = [d[s] for s in seeds]
    before = [r["delivered_before"] for r in rs]
    after = [r["delivered_after"] for r in rs]
    oc = {}
    for r in rs: oc[r["outcome"]] = oc.get(r["outcome"], 0) + 1
    under = sum(x < 0.9 for x in before)
    print(f"{name}: n={len(rs)} before mean={st.mean(before):.3f} under0.9={under} after mean={after and st.mean(after):.3f} outcomes={oc}")
summ(a, "base"); summ(b, "proto")
# paired on seeds measured (rerouted/not_restored) in both
both = [s for s in seeds if a[s]["outcome"] in ("rerouted","not_restored") and b[s]["outcome"] in ("rerouted","not_restored")]
def med(d):
    xs = sorted(d[s]["restored_s"] if d[s]["restored_s"] is not None else 1e9 for s in both)
    return xs[len(xs)//2] if xs else None
held = lambda d: sum(1 for s in both if (d[s]["held_after"] or 0) >= 0.9)
print(f"paired measured n={len(both)} median restored base={med(a)} proto={med(b)} held>=0.9 base={held(a)} proto={held(b)}")
for s in seeds:
    print(s, f'{a[s]["delivered_before"]:.2f}->{b[s]["delivered_before"]:.2f}', f'after {a[s]["delivered_after"]:.2f}->{b[s]["delivered_after"]:.2f}', a[s]["outcome"], "->", b[s]["outcome"])
