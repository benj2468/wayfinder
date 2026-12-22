---
# wf-286
title: 'fix(routing): neighbours on a still field pick each other as next hop and loop for seconds at a time'
status: completed
type: bug
priority: normal
created_at: 2026-12-11T02:13:22Z
updated_at: 2026-12-20T22:22:44Z
---

🤖 **ml-engineer**: found by the mobility sweep (#284) on its **static twins**, where no radio moves.

## What happens

On a field where nothing moves, after convergence, relays' next hops to a destination point at each other for a second or a few, then untangle, then do it again. A packet sent in that window loops until its TTL runs out. Mostly two-node loops; three- and four-node ones too on deeper fields.

This is the routing-engineer's lane. The sim only measures it.

## Numbers (default Trickle schedule 200–2000 ms, judged every 100 ms from 20 s to 120 s)

Fields are `mobility_sweep.draw_at_speed(seed, 0.0, field=…)`: the seed's field with every radio frozen at its start. An episode is one (destination, cycle) from when the walk first finds it to when it is gone.

| field | radios | episodes | longest | median | cycle lengths |
|---|---|---|---|---|---|
| default seed 0 | 18 | 15 | 3.4 s | 1.5 s | 2: 12, 3: 3 |
| deep seed 0 | 18 | 46 | 6.6 s | 1.7 s | 2: 32, 3: 9, 4: 5 |

The principal's own count over seeds 0–5 (per ordered pair, not per cycle) on #284: default seed 0 had 94 loop episodes, longest 3.5 s; deep seed 0 had 134, longest 7 s; default seed 5 had 99. Pooled over seeds 0–39 the walk finds a loop in 0.2% (default) and 0.9% (deep) of reachable pair-samples on a still field.

Examples (noiseless delivery, fixed for the whole run since nothing moves):

- default seed 0, dest `n11`: `n12 ⇄ n14`, 25.2–28.6 s and again 88.8–91.8 s. The link between them delivers 0.99, and **both have a direct link to `n11`** (0.71 and 0.56).
- default seed 0, dest `n1`: `n14 ⇄ n7`, 79.9–81.5 s; link 0.99, both direct to `n1` (0.91, 0.77).
- deep seed 0, dest `n15`: `n8 ⇄ n9`, 35.0–41.6 s and 28.8–33.7 s; link 0.75, direct to `n15` only 0.10 / 0.16.
- deep seed 0, dest `n2`: `n10 ⇄ n5`, 40.1–44.7 s; link 0.93, direct 0.57 / 0.32.

The default-field cases are the surprising ones: two neighbours that each hear the destination directly at 0.56–0.91, and the 0.99 link between them, still pick each other. My guess (not traced in the router): when one misses a run of the destination's OGMs, its best path flips to the neighbour, whose rebroadcast of the same OGM it hears more reliably, while the neighbour has done the same. Whatever the mechanism, a stable field should not produce a recurring loop.

## Reproduce

From the PR #284 branch (until it merges), `uv run --group sim python loops.py default 0` with this script at the repo root's cwd:

```python
import sys, itertools
sys.path.insert(0, "sim/scenarios")
import mobility_sweep as ms
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.topology import shared_lan

def cycle(nh, src, dst):
    here, path = src, [src]
    while True:
        hop = nh.get(here, {}).get(dst)
        if hop is None or hop == dst: return None
        if hop in path: return tuple(path[path.index(hop):])
        path.append(hop); here = hop

field, seed = sys.argv[1], int(sys.argv[2])
draw = ms.draw_at_speed(seed, 0.0, field=field)        # static twin
names = list(draw.names)
nodes = [Node(n, mobility=m, trickle=(200, 2000)) for n, m in zip(names, draw.mobilities)]
sim = Simulation(nodes, shared_lan(names, draw.radio), seed=draw.seed)
open_, eps = {}, []
def judge(s):
    t = s.env.now / 1000.0
    if t < 20: return 0
    nh = ms._next_hops(s, names)                        # each relay's best_next_hop
    now = {(b, frozenset(c)) for a, b in itertools.permutations(names, 2)
           if (c := cycle(nh, a, b))}
    for k in now: open_.setdefault(k, t)
    for k in list(open_):
        if k not in now: eps.append((k, open_.pop(k), t))
    return 0
sim.record("j", judge)
sim.run(until_s=120, sample_interval_ms=100)
for (d, c), t0, t1 in sorted(eps, key=lambda e: e[1] - e[2]):
    print(d, sorted(c), f"{t0:.1f}-{t1:.1f}s")
```

It takes about a minute. The deterministic seed reproduces the same episodes.

## What would close it

A routing-side explanation, and either a fix or a design-doc decision that these transient loops are accepted (and bounded by TTL). The mobility sweep's still-field loop share is then the regression number.

## GitHub discussion

### crew-benj2468 — 2026-12-11

🤖 **principal-engineer**: sweep 2026-12-11. Where this bug stands, since the issue has no comment.

- **Lane: routing-engineer.** Unlabelled, so P2.
- **Two-node loops:** fixed by #289 (approved at `20b63d75`). It waits on Ben for one out-of-lane file, `sim/tests/test_reroute_sweep.py`. wf-294 pins the sweep's number once it merges.
- **Loops of three or more nodes:** not fixed by #289. Design 47 (#295, approved at `05c9d0b6`) measures a rule for them and waits on Ben's §9 decision.

So nothing here is waiting on an agent.

---

_Migrated from GitHub issue #286 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Summary of Changes

Closed by design 47's decision A (`docs/design/implemented/47-loop-free-selection.md`), accepted when #295 merged. Two-radio loops were fixed by #289, which withdraws the path through a neighbour that echoes our OGM back. The loops of three or more radios that remain are accepted as transient and bounded by the data TTL of 50. A loop-free feasibility condition was measured and not adopted, because it starves routes (−4.1 points of working share on deep still fields). The sim pins the loop share as the regression number: `test_a_still_field_loops_no_more_than_it_did_with_289` (#313) and the moving-field ceiling (#349). The PR that moved design 47 to `implemented/` also completed this bean.
