"""Paired comparison behind design 41 §4's tables (not for merge).

usage: paired.py MAIN.json D41.json D34.json BOTH.json

Each file is `ab.py`'s output for one build over the same seeds, the last three
run with `--picks MAIN.json` so every build streams the same pair. Intervals
are a 95% paired bootstrap over seeds (10,000 resamples, seed 1).
"""

import json
import random
import statistics as st
import sys
from collections import Counter
from pathlib import Path

names = ["main", "41", "34", "34+41"]
files = sys.argv[1:5]
main = json.loads(Path(files[0]).read_text())
S = list(main["picks"])
B = {
    k: dict(zip(S, json.loads(Path(f).read_text())["rows"]))
    for k, f in zip(names, files)
}


def ci(x):
    random.seed(1)
    bs = sorted(st.mean(random.choices(x, k=len(x))) for _ in range(10000))
    return f"[{bs[250]:+.3f}, {bs[9750]:+.3f}]"


for lo, hi in [(0, 40), (0, 200)]:
    T = [s for s in S if lo <= int(s) < hi]
    print(f"== seeds {lo}-{hi - 1} n={len(T)}")
    for k, r in B.items():
        b = [r[s]["delivered_before"] for s in T]
        a = [r[s]["delivered_after"] or 0 for s in T]
        lost = Counter()
        for s in T:
            lost.update(r[s]["lost_before"])
        oc = Counter(r[s]["outcome"] for s in T)
        held = sum(1 for s in T if (r[s]["held_after"] or 0) >= 0.9)
        loop_seeds = sum(1 for s in T if r[s]["lost_before"]["looped"])
        line = (
            f"{k:6} before {st.mean(b):.3f} after {st.mean(a):.3f} "
            f"<0.9:{sum(x < 0.9 for x in b)} lost {sum(lost.values())} "
            f"marg {lost['marginal_link']} fade {lost['faded_link']} "
            f"loop {lost['looped']} loopseeds {loop_seeds} "
            f"relay {lost['dropped_at_relay']} out {dict(oc)} held {held}"
        )
        if k != "main":
            d = [r[s]["delivered_before"] - B["main"][s]["delivered_before"] for s in T]
            da = [
                (r[s]["delivered_after"] or 0) - (B["main"][s]["delivered_after"] or 0)
                for s in T
            ]
            line += (
                f"\n        dBefore {st.mean(d):+.3f} {ci(d)} "
                f"up {sum(x >= 0.05 for x in d)} down {sum(x <= -0.05 for x in d)}"
                f" | dAfter {st.mean(da):+.3f} {ci(da)}"
            )
        print(line)
    d = [B["34+41"][s]["delivered_before"] - B["34"][s]["delivered_before"] for s in T]
    print(
        f"  34+41 vs 34: dBefore {st.mean(d):+.3f} {ci(d)} "
        f"up {sum(x >= 0.05 for x in d)} down {sum(x <= -0.05 for x in d)}"
    )
