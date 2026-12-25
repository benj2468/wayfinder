# ruff: noqa
"""Pools `longflat.py` outputs by distance: oneway_sum.py FILE_PREFIX...
Prints delivered / looped %, weighted by pairs, for each prefix's seeds."""

import ast
import glob
import re
import sys

for prefix in sys.argv[1:]:
    files = sorted(glob.glob(f"{prefix}-[0-9]*.txt"))
    pool = {}
    for f in files:
        for line in open(f):
            m = re.match(r"  hops (\d+)-.*at 0: \d+/(\d+), no route (\d+); (.*)", line)
            if m:
                pairs = int(m[2]) + int(m[3])
                fates = ast.literal_eval(m[4])
                row = pool.setdefault(int(m[1]), [0, 0.0, 0.0])
                row[0] += pairs
                for k, fate in ((1, "delivered"), (2, "looped")):
                    row[k] += pairs * float(fates.get(fate, "0%")[:-1])
    cells = [f"{h}+: {d / n:.0f}/{l / n:.1f}" for h, (n, d, l) in sorted(pool.items())]
    print(f"{prefix} ({len(files)}) ", "  ".join(cells))
