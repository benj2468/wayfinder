import json
import random
import statistics as st
from collections import Counter
from pathlib import Path

names = ["main", "stale", "displace", "margin16"]
R = {
    n: json.loads(
        Path(f"libs/wayfinder-test/prototype/measure43/out/m{i}.json").read_text()
    )["rows"]
    for i, n in enumerate(names)
}
S = sorted(R["main"], key=int)


def ci(x):
    random.seed(1)
    bs = sorted(st.mean(random.choices(x, k=len(x))) for _ in range(10000))
    return f"[{bs[250]:+.3f}, {bs[9750]:+.3f}]"


for lo, hi in [(0, 40), (0, 200)]:
    T = [s for s in S if lo <= int(s) < hi]
    print(f"== seeds {lo}-{hi - 1} n={len(T)}")
    for k, r in R.items():
        b = [r[s]["delivered_before"] for s in T]
        a = [r[s]["delivered_after"] or 0 for s in T]
        lost = Counter()
        for s in T:
            lost.update(r[s]["lost_before"])
        oc = Counter(r[s]["outcome"] for s in T)
        held = sum(1 for s in T if (r[s]["held_after"] or 0) >= 0.9)
        full = sum(1 for s in T if r[s]["slot"][0])
        better = sum(1 for s in T if r[s]["slot"][2])
        line = (
            f"{k:9} before {st.mean(b):.3f} after {st.mean(a):.3f} <0.9:{sum(x < 0.9 for x in b)} "
            f"lost {sum(lost.values())} {dict(lost)} out {dict(oc)} held {held} "
            f"| seeds w/ full-table sighting {full}, w/ better newcomer {better}, "
            f"sightings {sum(r[s]['slot'][0] for s in T)} stale {sum(r[s]['slot'][1] for s in T)} better {sum(r[s]['slot'][2] for s in T)}"
        )
        if k != "main":
            d = [r[s]["delivered_before"] - R["main"][s]["delivered_before"] for s in T]
            da = [
                (r[s]["delivered_after"] or 0) - (R["main"][s]["delivered_after"] or 0)
                for s in T
            ]
            line += (
                f"\n          dBefore {st.mean(d):+.3f} {ci(d)} up {sum(x >= 0.05 for x in d)} down {sum(x <= -0.05 for x in d)}"
                f" | dAfter {st.mean(da):+.3f} {ci(da)}"
            )
        print(line)
