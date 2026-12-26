import json, sys
from collections import defaultdict
from statistics import fmean
R = defaultdict(list)
for l in open(sys.argv[1] if sys.argv[1:] else "out.jsonl"):
    d = json.loads(l); o = " ".join(f"{k}={d[k]}" for k in ("spec", "cap", "slow", "norelay", "ka", "ret", "buoys", "bytes", "hint", "refute", "guard") if k in d)
    R[d["event"], d["arm"], o].append(d)
m = lambda v: round(fmean(v), 1) if (v := [x for x in v if x is not None]) else None
def col(ds, k): return m([d.get(k) for d in ds])
def cols(ds, k): return [m([d[k][i] for d in ds]) for i in range(5)]
for k in sorted(R):
    ds = R[k]
    print(*k, "n", len(ds), "| before up", col(ds, "up"), "down", col(ds, "down"), "hops", col(ds, "up_hops"), col(ds, "down_hops"), "lat", col(ds, "lat"), "idle busy", col(ds, "idle_sea_busy"), "busy", col(ds, "sea_busy"), "gw", col(ds, "gateways"), "asym", col(ds, "asym"),
          "\n     after up", cols(ds, "after"), "down", col(ds, "after_down"), "| hit", col(ds, "hit"), cols(ds, "hit_after"), "handed", col(ds, "handed"), "notices", col(ds, "notices"), *(["near/far", col(ds, "near"), col(ds, "far")] if k[0] == "split" else []), *(["masters", col(ds, "masters_before"), col(ds, "masters_end")] if k[1] == "vrrp" else []),
          "chg", m([d["changes"].get("false", 0) for d in ds]), m([d["changes"].get("true", 0) for d in ds]))
