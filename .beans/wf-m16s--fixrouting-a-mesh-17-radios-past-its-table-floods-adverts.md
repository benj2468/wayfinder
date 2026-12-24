---
# wf-m16s
title: 'fix(routing): a mesh 17 or more radios past its table multiplies its advert traffic'
status: completed
type: bug
priority: high
tags:
    - area::routing
created_at: 2026-12-24T21:10:00Z
updated_at: 2026-12-24T21:40:00Z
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

## Summary of Changes

The memory was only part of it. Two things fed the storm:

1. **Trickle.** A neighbour evicted and then dropped from the eviction memory looked new when heard again, and a new neighbour resets our announcing to its fastest rate. Now a neighbour that has shown it hears us (an echo, or a current proof on an authenticated mesh) does not, when the table is full. No memory needed. This alone brings 64 radios on 32 slots from 76 to 370 frames/s per node down to 11.
2. **Late copies.** Further past the edge, a copy of an OGM already flooded was flooded again. An originator leaving the eviction memory now leaves a 4-byte fingerprint of its last OGM (`FORGOTTEN_FLOODS`, 32 of them).

The protection ends at slots + 48 others: 81 radios on a 32-slot board, 65 on a 16-slot one. In a prototype 100 radios on 32 slots still stormed with 32 fingerprints and did not with 64. 64 would cost 128 B more on every board.
