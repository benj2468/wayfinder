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

1. **Trickle.** A neighbour evicted and then dropped from the eviction memory looked new when heard again, and a new neighbour resets our announcing to its fastest rate. Now a neighbour that has shown it hears us (an echo, or a current proof on an authenticated mesh) does not, when the table is full. No memory needed. This alone brings 64 radios on 32 slots from 76 frames/s per node to 11.
2. **Late copies.** Further past the edge, a copy of an OGM already flooded was flooded again. An originator leaving the eviction memory now leaves a 4-byte fingerprint of its last OGM (`FORGOTTEN_FLOODS`, 32 of them).

The protection ends at slots + 48 others: 81 radios on a 32-slot board, 65 on a 16-slot one. In a prototype 100 radios on 32 slots still stormed with 32 fingerprints and did not with 64. 64 would cost 128 B more on every board.

### Each half alone

Frames/s per node, 32 slots, this branch with each half switched off:

| radios | neither | flood half | Trickle half | both |
| --- | --- | --- | --- | --- |
| 64 | 76 (2 seeds) | 74 (2) | 11 (4) | 11 (4) |
| 66 | | | 8 to 10 in one seed, 840 in the other | |
| 70 | | | over 2,000 (2) | |
| 81 | | | did not finish (4) | 13 (4) |
| 85 | | | | 11 (2) |
| 100 | | | did not finish (4) | did not finish (4) |

So neither half is enough alone: without the Trickle half 64 radios storm, and without the flood half about 66 do. "Did not finish" is 140 simulated seconds not done in 130 s of wall time; the 81-radio runs with both halves took about 10 s.

Delivery, mean of 4 seeds, at 40 to 80 s and again at 100 to 140 s. The two agree with `main`'s eviction order, so those meshes had settled:

| radios | eviction order | to HQ | from HQ |
| --- | --- | --- | --- |
| 64 | `main` | 43%, 44% | 43%, 43% |
| 64 | #564 | 95%, 99.8% | 49%, 44% |
| 81 | `main` | 30%, 31% | 29%, 29% |
| 81 | #564 | 93.8%, 99.5% | 36.9%, 31.9% |

From HQ stays low with either order: HQ holds 32 routes and sends to 63 or 80 radios.

**To repeat.** A square grid, 450 m apart with 700 m of range, Trickle 1 to 10 s, `Simulation(seed=1..4)`, and one packet each 2 s between HQ (a corner) and every other radio, both ways. No airtime limit. The 32-slot build is `originators: 32` in the `default` profile (`libs/wayfinder/src/lib.rs`), then `maturin build --release` in `libs/wayfinder-py`. In `sim/`:

```python
names = ["hq"] + [f"n{i}" for i in range(1, n)]
side = math.ceil(math.sqrt(n))
nodes = [Node(m, mobility=Static(Vec3((i % side) * 450.0, (i // side) * 450.0, 2.0)), trickle=(1000, 10000))
         for i, m in enumerate(names)]
links = shared_lan(names, FreeSpacePathLoss(tx_power_dbm=24.0, max_range_m=700.0, delivery_steepness=1.0))
```

Adverts are `tx_frames` over the window, divided by radios and seconds, so they include the data frames (a few per second at most). The 66, 70 and 85 rows ran 80 s with no traffic.
