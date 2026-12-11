# ruff: noqa
# Throwaway measurement script for design 47, not part of the sim.
import json
import sys
from collections import Counter, defaultdict

for label in sys.argv[1:]:
    rows = [json.loads(l) for l in open(f"/tmp/feas/{label}.jsonl")]
    g = defaultdict(list)
    for r in rows:
        g[(r["field"], r["speed"])].append(r)
    for k, rs in sorted(g.items()):
        st = Counter()
        for r in rs:
            st.update(r["states"])
        reach = sum(v for s, v in st.items() if s != "unreachable")
        sz = Counter()
        for r in rs:
            sz.update(r["sizes"])
        two = sz.get("2", 0)
        more = sum(v for s, v in sz.items() if s != "2")
        print(
            f"{label:9} {k[0]:7} {k[1]:>4} n={len(rs)} working={st['working'] / reach:.4f} loop={st['loop'] / reach:.5f} "
            f"no_route={st['no_route'] / reach:.4f} dead_end={st['dead_end'] / reach:.4f} weak={st['weak_link'] / reach:.4f} gone={st['gone_link'] / reach:.4f} "
            f"loop_s={sum(r['loop_s'] for r in rs):.1f} longest={max(r['longest'] for r in rs)} 2cyc={two} 3+cyc={more} changes={sum(r['changes'] for r in rs)}"
        )
