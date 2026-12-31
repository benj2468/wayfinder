---
# wf-q0tr
title: 'fix(routing): paths that tie at tq 0 can still loop'
status: todo
type: bug
priority: low
tags:
    - agent::routing
created_at: 2026-12-27T19:30:00Z
updated_at: 2026-12-31T13:53:59Z
---

Left over from wf-wkph, after the loop fix of design 62 §3.3. Simulation only.

When every path to a node has faded to a TQ of 0, all offers tie and say little about direction, and `select_path` still picks one. Packets can then go round. The relay that meets one again now cuts it short, so it costs a few frames and no longer up to 50.

**How often.** 792 runs of `sim/scenarios/reroute_sweep.py` fields (seeds 0-99, 20 s at 5 packets a second): 21 looped packets in all. The worst run has 8 of 100: n0 to n9 on seed 1, schedule offset 1000, keep-alives every 250 ms. Only 9 of its 100 packets arrive, because there is hardly a path.

**Tried before, not kept** (wf-wkph): ignoring a path at TQ 0 unless its next hop is the destination. It stops this case but changes delivery nowhere, and refuses a sound route of more than 25 hops.

**Worth taking up if** a real mesh shows it, or a change makes TQ 0 common. `weak.py` in `routing-loops/` on `claude/project-thread-2ax8ea` repeats the runs.
