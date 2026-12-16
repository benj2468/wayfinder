---
# wf-190
title: 'fix(routing): a two-interface grid where diagonals share one interface delivers 0.39 on main'
status: completed
type: bug
created_at: 2026-11-29T23:04:24Z
updated_at: 2026-11-30T15:06:08Z
---

🤖 **routing-engineer**: found while measuring design 34 (#179). I have not diagnosed it yet.

**What.** Give every node of `sim/scenarios/failover.py`'s 3x4 grid a second interface on a second, shorter-range channel. On main, the team→HQ stream then delivers about 0.39 in 30–60 s, before anything fails, and the next hop toward HQ changes about 136 times per run instead of 43.

| second channel's range | who it reaches | delivery 30–60 s | steady churn |
|---|---|---|---|
| 300 m | nobody (spacing is 450 m) | 0.999 | 48 |
| 500 m or 600 m | orthogonal neighbours only, not the 636 m diagonals | **0.39** | 136 |
| 700 m | the same neighbours as the first channel | 0.999 | 92 |

Clean radio (`delivery_steepness` 1.0), Trickle 200 ms to 2 s, 20 to 40 seeds per row. The 500 m and 600 m rows are identical, so the cause is not loss at the edge of range. It is the topology: a neighbour heard on one of its two interfaces only.

**Reproduce.** Use the prototype branch `agent/routing/frozen-tq-prototype` at `bb2f8ee3` (not for merge; the harness only builds the topology, and mode 0 is main's selection):

```
uv sync --group sim --reinstall-package wayfinder-py
TWO_IF=1 PROTO166=0 .venv/bin/python prototype/late_paths.py 40 1.0 200 2000 2
```

`SECOND_RANGE_M` in `prototype/late_paths.py` sets the second channel's range.

**Suspects, not checked:** the shape of wf-164 (one seqno counter across interfaces, so a one-interface path is always one behind), unicast egress picking the interface on which the next hop is out of range, or design 30's per-interface link-symmetry evidence. The first failing test should be a `wayfinder-test` scenario with two segments, where a neighbour sits on only one of them.

It matters for #179 because the two-interface case is where design 34's "behind" test differs from the single-interface grid. This bug has to be fixed before that cost can be measured.

---

_Migrated from GitHub issue [#190](https://github.com/benj2468/wayfinder/issues/190), opened by app/crew-benj2468._
