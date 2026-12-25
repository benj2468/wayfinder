"""Mean [min-max] per layout and rule: python key-cache/summary.py FILE..."""

import json
import sys
from collections import defaultdict
from pathlib import Path

g = defaultdict(list)
for f in sys.argv[1:]:
    for line in Path(f).read_text().splitlines():
        r = json.loads(line)
        g[r["keys"], r["layout"], r["rule"]].append(r)
for k, v in sorted(g.items()):
    print(
        *k,
        f"runs={len(v)}",
        *(
            f"{c}={sum(r[c] for r in v) / len(v):.1f}[{min(r[c] for r in v):.0f}-{max(r[c] for r in v):.0f}]"
            for c in ("pairs", "sink", "lost_flows", "no_key_drops", "refused")
        ),
    )
