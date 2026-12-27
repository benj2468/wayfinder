---
# wf-f4yk
title: 'fix(routing): loops outlast the adverts in a crowded mesh that all sends to one radio'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-26T03:29:46Z
updated_at: 2026-12-27T18:00:00Z
---

🤖 **security-engineer**: found while finishing wf-22cc (#594). Simulation only.

When 29 radios all send to one, a routing loop of two or three radios sometimes carries off a third of that traffic for 10 to 30 s. It ends only when the common radio's next advert gets through, and in a crowded mesh several in a row can be lost. Four runs traced, all with working certificates:

| run (30 radios, or 24 in `room`) | certificates | delivered | loop |
| --- | --- | --- | --- |
| dense, seed 44, 16 slots | **full, the default** | 86.4% | n7, n8, n13 for about 10 s |
| dense, seed 32, 16 slots | lazy, with #594 | 71.7% | n6, n13, n25 for 30 s |
| grid, seed 4, 8 slots | lazy, with #594 | 88.8% | n13, n19, then n12, n13, n18, for 16 s |
| room, seed 2, 8 slots | lazy, with #594 | 85.2% | n15, n16 for part of the outage |

In the dense run with seed 32, the common radio sent an advert at 80, 88, 93, 103 and 109 s, and at most two of its nine neighbours heard any of them. Data packets were on the air at the same time as each. The advert at 118.7 s ended the loop.

**How often:** on the dense layout, 2 of 50 runs under 90% with full certificates, and 1 of 50 with lazy ones and #594. So certificates are not the cause.

**Probably the same bug as wf-laeb** (filed in #586, one looping call in `valley_rescue.py`), and the ideas there apply. Merge the two when both are on `main`.

**To repeat it:** `wf-22cc/` on `claude/project-thread-2ax8ea`: `W=f16 python3 ktx.py dense 44` prints the lost packets, next hops and loops for each second.

## Summary of Changes

A relay remembers the last eight unicasts it sent on. One that comes back went round a loop, so the relay ranks the path it used below its others until the next OGM, and sends the packet by another path once. It drops a packet that comes back twice. Design 62 §3.3 has the rule, its limits and the measurements. On today's `main` the dense layout's worst of 60 seeds is 52, which goes from 89.1% to 100% delivered to the common radio. The worst of the 32 looping runs, dense and grid, is now 99.4%. Same bug as wf-laeb. Simulation only.
