---
# wf-m16s
title: 'fix(routing): a mesh 17 or more radios past its table multiplies its advert traffic'
status: todo
type: bug
priority: high
tags:
    - area::routing
created_at: 2026-12-24T21:10:00Z
updated_at: 2026-12-24T21:10:00Z
---

🤖 **routing-engineer**: found while measuring design 63.

A full originator table remembers the sequence numbers of the last 16 originators it dropped (`EVICTED_SEQNO_MEMORY`, `libs/batman/src/lib.rs`), so an old copy of their adverts is not flooded again (#104). With more than 16 originators outside the table, one is forgotten before it is heard again, counts as a first sighting, and each late copy is re-flooded.

The doc comment says such a mesh degrades "to the old behaviour for the excess, never worse". The old behaviour is the storm:

| radios | slots | remembered | frames/s per node | to HQ, #564's rule |
| --- | --- | --- | --- | --- |
| 144 | 128 | 16 | 25 | 99.4% |
| 169 | 128 | 16 | 200 | 96.2% |
| 169 | 128 | 64 | 28 | 99.1% |
| 64 | 32 | 16 | 76 to 369 over 4 seeds | 92.7% |
| 64 | 32 | 64 | 11 | 94.8% |

It does not depend on which row is dropped: `main`'s rule gives 195 and 76 on the two storm rows. The simulated radio had no airtime limit, so the delivery figures are optimistic. The edge is slots + 16 others: with 32 slots (nRF, ESP), 49 radios send 9 frames/s per node, 50 send 20 and 52 send 54. For a 16-slot STM32 it would be 34 radios, not run.

**Options**

1. A larger memory where RAM allows, as a capacity-profile parameter. 64 entries cost 1.3 KB more, at 28 bytes each.
2. Smaller entries, so more fit: the MAC and the sequence number are 10 of the 28 bytes.
3. When the memory itself overflows, re-flood an unknown originator's advert at a bounded rate. The first two only move the edge; this removes it.

Check the WL55's RAM and stack budget first. Add the 64-radio, 32-slot case as a test.
