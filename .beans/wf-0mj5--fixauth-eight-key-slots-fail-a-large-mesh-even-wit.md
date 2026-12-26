---
# wf-0mj5
title: 'fix(auth): eight key slots fail a large mesh even with full certificates'
status: todo
type: bug
priority: low
tags:
    - area::auth
created_at: 2026-12-26T00:35:13Z
updated_at: 2026-12-26T00:35:13Z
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
