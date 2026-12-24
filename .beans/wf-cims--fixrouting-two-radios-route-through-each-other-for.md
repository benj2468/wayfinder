---
# wf-cims
title: 'fix(routing): two radios route through each other for up to two seconds when a new round begins'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-24T18:59:51Z
updated_at: 2026-12-24T18:59:51Z
---

🤖 **routing-engineer**: found while measuring design 43 (wf-230).

**What happens.** With nothing moving, two neighbours each name the other as next hop to the same destination, for 0.05 to 2 s. On still deep fields (mobility_sweep, seeds 0-39, two schedule draws) loops of any length, counted whatever the links are, went from 0.284% of routes to 0.444% with design 43. On seeds 0-5 of both populations, `main` had one two-node loop and design 43 about thirty. Packets lost in loops in the reroute sweep fell all the same (135 to 41 over 394 runs), so this costs less than it looks.

**Why, from the tables of five of them (seed 0, default field).** When a new sequence number arrives, the hold on the advertised next hop is released (`advertised_tq = None`, design 47 section 11). Until this node re-floods the new number it may move to any path, including a neighbour's offer from the previous round. If that neighbour makes the same move towards this node, both point at each other until one hears the other's re-flood stamped with its own address. In one of the five the hold had probably been dropped another way: the advertised next hop's path was withdrawn by such a stamp, and the node fell back on an older offer. That one lasted 1.2 s. This is read from table snapshots, not from a trace of the frames.

Design 43 makes it more common because strong neighbours now usually hold a path through each other, where they used to be shut out by whoever was heard first.

**Not decided.** Whether to restrict what a node may move to before it has re-flooded the new number, for example to offers carrying that number. That changes selection, so it is a design doc first, measured on forty seeds or more. `STILL_LOOP_CEILING` in `sim/tests/test_mobility_sweep.py` was raised for design 43 and should come back down with the fix.
