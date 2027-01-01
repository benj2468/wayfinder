---
# wf-vm28
title: 'task(routing): trace why seed 14 of the hog-next-to-hq cell delivers 62% with the sender tie-breaker'
status: todo
type: task
tags:
    - agent::routing
created_at: 2027-01-01T18:59:15Z
updated_at: 2027-01-01T18:59:15Z
---

🤖 **routing-engineer**: from wf-l485 (#735). With the member next to HQ sending 4 packets/s to every address (40 radios, 32 slots), seed 14 is the worst seed of both rules: 68.2% to HQ with #564's order (`used`) and 61.8% with wf-l485's tie-breaker, the one seed where the tie-breaker loses by more than a point (32-seed mean 90.5 → 96.9). Build: `054fc983` (branch `agent/routing/l485-m4x2-measure`), `WF_KEEP_RULE=used-m4x2 WF_SLOTS=32 uv run python sim/scenarios/keep_rule.py --traffic hog:4:1 --nodes 40 --seeds 14`: 8,997 evictions, 139 of rows in use, 436 packets dropped at a relay, none looped.

To do:

- [ ] Find which rows the relays near HQ evict on seed 14, and why the tie-breaker makes it worse there.
- [ ] Say whether it is a fault in the rule (then file a fix) or the cost of a 32-slot table with 40 radios.
