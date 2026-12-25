# ruff: noqa
"""PROTOTYPE, not for merging: paired comparison of `long_paths.py` outputs.
`long_paths_sum.py DIR BASE VARIANT...`; 95% bootstrap over seeds."""

import json
import random
import sys
from collections import defaultdict
from pathlib import Path

d, base, *vs = sys.argv[1:]


def load(v, w):
    p = Path(d, v, w + ".jsonl")
    return [json.loads(l) for l in open(p)] if p.exists() else []


def boot(a, b, num, den):
    ks = sorted({k for k in a if k in b})
    by = defaultdict(list)
    for k in ks:
        by[k[1]].append(k)
    g = list(by.values())

    def r(x, s):
        return 100 * sum(num(x[k]) for k in s) / max(1, sum(den(x[k]) for k in s))

    def diff(s):
        return r(b, s) - r(a, s)

    rng = random.Random(0)
    bs = sorted(
        diff([k for x in rng.choices(g, k=len(g)) for k in x]) for _ in range(1000)
    )
    return f"{r(a, ks):7.3f} -> {r(b, ks):7.3f}  {diff(ks):+.3f} [{bs[25]:+.3f},{bs[974]:+.3f}] n={len(ks)}"


for w, sect in (
    ("loops", "states"),
    ("flows", "fates"),
    ("reroute", "before"),
    ("reroute", "after"),
):
    A = load(base, w)
    if not A:
        continue
    key = lambda r: (
        (r.get("field"), r.get("speed"), r.get("ka")),
        r["seed"],
        r["offset"],
    )
    shapes = sorted({key(r)[0] for r in A}, key=str)
    for v in vs:
        B = load(v, w)
        for sh in shapes:
            for split in sorted({r["offset"] for r in A}) if w == "loops" else [None]:
                f = lambda R: {
                    key(r): r[sect]
                    for r in R
                    if key(r)[0] == sh and split in (None, r["offset"])
                }
                a, b = f(A), f(B)
                if not b:
                    continue
                for s in sorted({k for x in a.values() for k in x}):
                    print(
                        w,
                        sect,
                        v,
                        sh,
                        split,
                        f"{s:16}",
                        boot(a, b, lambda x: x.get(s, 0), lambda x: sum(x.values())),
                    )
