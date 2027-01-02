---
# wf-vm28
title: 'task(routing): trace why seed 14 of the hog-next-to-hq cell delivers 62% with the sender tie-breaker'
status: completed
type: task
priority: normal
tags:
    - agent::routing
created_at: 2027-01-01T18:59:15Z
updated_at: 2027-01-02T03:47:06Z
---

🤖 **routing-engineer**: from wf-l485 (#735). With the member next to HQ sending 4 packets/s to every address (40 radios, 32 slots), seed 14 is the worst seed of both rules: 68.2% to HQ with #564's order (`used`) and 61.8% with wf-l485's tie-breaker, the one seed where the tie-breaker loses by more than a point (32-seed mean 90.5 → 96.9). Build: `054fc983` (branch `agent/routing/l485-m4x2-measure`), `WF_KEEP_RULE=used-m4x2 WF_SLOTS=32 uv run python sim/scenarios/keep_rule.py --traffic hog:4:1 --nodes 40 --seeds 14`: 8,997 evictions, 139 of rows in use, 436 packets dropped at a relay, none looped.

To do:

- [x] Find which rows the relays near HQ evict on seed 14, and why the tie-breaker makes it worse there.
- [x] Say whether it is a fault in the rule (then file a fix) or the cost of a 32-slot table with 40 radios.

## Summary of Changes

🤖 **routing-engineer**: traced on 054fc983 with `sim/scenarios/keep_rule_trace_vm28.py` (f6d23462, branch `agent/routing/l485-m4x2-measure-trace`, not for merging), which reproduces the bean's numbers exactly (68.2% and 61.8%).

**It is the cost of a 32-row table, not a fault in either rule.** With `WF_SLOTS=40` seed 14 delivers 99.8% to HQ under both rules, with no evictions.

**What happens.** Every packet lost to HQ (360 under `used`, 436 under the tie-breaker) is dropped at one relay, n1. n1 is the hog: it sends to all 39 other radios, so its own traffic needs 39 rows and it has 32. It evicts about 310 times in the 60 s window under either rule. HQ is evicted there first while in use (at 69.8 s under `used`, 75.6 s under the tie-breaker), once every row has been used within a round and a tie falls on it. After that, HQ cannot keep a row. Each time an OGM re-admits it, the new row starts at `NEVER_USED` (the constant at `libs/batman/src/lib.rs:1030` on `main` 239abf2e, given to a new row at `libs/batman/src/engine.rs:2502`) beside 31 rows the hog is using, so it is the next victim: 8 to 10 of the 11 evictions of HQ are of a row that was never used and held for 0 ms. Every one of those evictions lands at the same phase of the sim's 250 ms step (69 802, 75 552, 81 552 three times, 87 802, 97 302 twice, … ms), so "held for 0 ms" means HQ's OGM and other absent originators' OGMs were processed in the same instant, before any packet could mark the row. Packets the other radios send to HQ through n1 cannot mark an absent row as used, so the demand for HQ never counts. n1 had no next hop to HQ in 82 of 124 half-second samples under `used` and 93 under the tie-breaker.

**Why the tie-breaker loses here.** Nothing in its rule: the two runs differ by how long HQ's brief re-admissions last. Under `used`, one of them held for 6.25 s (107 to 113 s), and n1 had a route to HQ 21 s of the window against 15.5 s under the tie-breaker. The tie-breaker cannot help a row that has just come back, because its sender count starts empty too.

**Decision: no fix filed.** On the 40-row table the case is gone, and which destinations a relay loses when its own traffic overflows the table is design 63's question, not a fault. One property is worth knowing the next time design 63 is opened: once a row in demand is evicted from a table where every row is in use, it comes back only as a never-used row, so which destinations are kept depends on when they were admitted rather than on their demand. That property was seen with the sim's batched arrivals, where every frame of a step is delivered at once. It is not measured with arrivals spread over the step (design 50, wf-g2xw): the hog sends to HQ every 250 ms, so there a returning row would often get its first packet before the next newcomer evicts it, and the property may be much weaker. The conclusion about the table's size does not depend on it. Not measured either: why seed 14 is the worst seed (how many flows to HQ cross n1 on each seed).
