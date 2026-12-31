---
# wf-0mj5
title: 'fix(auth): eight key slots fail a large mesh even with full certificates'
status: completed
type: bug
priority: low
tags:
    - area::auth
created_at: 2026-12-26T00:35:13Z
updated_at: 2026-12-30T15:20:33Z
---

🤖 **routing-engineer**: found while measuring wf-22cc for #592. Simulation only.

With full certificates, the default, radios with the STM32 boards' table sizes (16 routes, 8 keys) lose most of their traffic once the mesh is far past those sizes. The same radios with room for every key do much better. `wf-k3y5/run.py` on `claude/project-thread-2ax8ea`, against `main` at `d24e56ee`, jittered grid with at most 8 neighbours each, 6 seeds, mean and worst run:

| routes | keys | 30 radios | 60 radios |
| --- | --- | --- | --- |
| 128 | 64 | 100.0% (99.9%) | 99.9% (99.8%) |
| 128 | 8 | 98.1% (93.3%), 10 seeds | 78.7% (72.1%) |
| 16 | 64 | 95.4% (94.3%) | 70.9% (65.7%) |
| **16** | **8** (STM32F411, WL55) | 93.8% (92.0%) | **19.6% (13.5%)** |
| 32 | 64 | not run | 95.3% (94.9%) |
| **32** | **16** (nRF, ESP) | 99.9% (99.8%) | 94.8% (93.6%) |

So the key slots cost the STM32 boards about 2 points at 30 radios and 51 at 60. On the nRF and ESP boards they cost under 1 point at 60. wf-k3y5 was judged at 30 radios only, so it did not show this.

**To repeat it:** the `build.sh` beside `run.py` caps only the key slots. For the 16- and 32-route rows, `originators` must be cut as well, in the `default` profile (`libs/wayfinder/src/lib.rs:97`). The output of these runs is not stored on that branch, so the table is the only record.

**Why low:** 60 signed radios are far more than these boards are meant for. They only have LoRa, where design 65 (#573) calculates room for about 5 to 8 signed radios on one channel. These runs used a fast channel with no airtime limit.

**Not traced:** why 8 keys fail at 60 radios when each has at most 8 neighbours. A likely reason is that a neighbour's key is displaced by a distant one before it is ever held, as in wf-k3y5.

**Worth taking up if** an STM32 board gets a faster link, or someone runs more than about 30 signed radios with one in the mesh.

## Summary of Changes

🤖 **security-engineer**: traced and fixed on `agent/security/neighbour-keys-before-relayed`.

**Cause.** Every OGM a node verifies caches its originator's key, however far
away. With 8 slots in a 60-radio mesh, distant originators displaced each
neighbour's key before it could answer a challenge and earn a hold, so the
neighbour was never proven and routes through it had no usable next hop. At
75 s a node with 7 radio neighbours held keys for as few as 1 of them; the
lost packets were nearly all `not_sent` with candidate next hops unkeyed.

**Fix.** The router now passes the OGM's link source
(`libs/wayfinder/src/lib.rs`, `verify_ogm_from(frame.src, …)` in the OGM gate
every target's `CentralRouter` runs). A key heard from its originator itself
is kept for a hold's length (`direct_until`) from originators heard through a
relay; a relayed originator takes only a slot nobody holds and no such
neighbour keeps, and is refused otherwise
(`libs/wayfinder/src/auth/pairwise.rs`, `admit_neighbor`).

**Measured** (the bean's harness, 60 radios, seeds 0-5, mean (worst)):
128 routes / 8 keys 84.2% (76.0%) → 99.9% (99.8%); 16 routes / 8 keys
22.2% (16.5%) → 69.2% (63.6%), both at `ebde41b9`. Default profile
unchanged (99.9% both). What is left of the 16-route row's loss is likely
the route table's, not the keys': the bean's 16 routes / 64 keys figure
(70.9%) is close, but was measured on an earlier `main`, so the two are not
a controlled comparison.

**Tests.** `auth::pairwise::tests::relayed_originators_cannot_push_out_a_neighbours_key`,
`a_relayed_copy_of_a_neighbours_ogm_keeps_it_protected`, and through
`CentralRouter::handle_frame`,
`ogm_auth_integration::originators_heard_through_a_relay_do_not_push_out_a_neighbours_key`.
