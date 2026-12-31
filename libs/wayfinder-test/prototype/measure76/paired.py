import json
import os
import statistics as st
import sys
from random import Random

d = os.environ.get("D", "out/")


def load(a):
    return {r["seed"]: r for r in map(json.loads, open(d + f"a{a}.jsonl"))}


base = load(0)


def ci(diffs, n=10000):
    rng = Random(0)
    m = sorted(st.fmean(rng.choices(diffs, k=len(diffs))) for _ in range(n))
    return (
        f"{st.fmean(diffs):+.1f} [{m[int(0.025 * n)]:+.1f}, {m[int(0.975 * n)]:+.1f}]"
    )


print(
    "arm0",
    {
        k: round(st.fmean(r[k] for r in base.values()), 3)
        for k in ("early", "late", "sends", "looped")
    },
)
for a in sys.argv[1:]:
    o = load(a)
    print(
        "arm" + a,
        {
            k: round(st.fmean(r[k] for r in o.values()), 3)
            for k in ("early", "late", "sends", "looped")
        },
    )
    for k in ("early", "late"):
        diffs = [100 * (o[s][k] - base[s][k]) for s in base]
        worst = sorted(diffs)[:3]
        print(
            f"  {k}: {ci(diffs)}  worst seeds {[(s, round(100 * (o[s][k] - base[s][k]), 1)) for s in sorted(base, key=lambda s: o[s][k] - base[s][k])[:3]]}  better {sum(x > 0 for x in diffs)}/{len(diffs)}"
        )
