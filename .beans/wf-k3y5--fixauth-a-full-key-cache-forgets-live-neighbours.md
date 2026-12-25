---
# wf-k3y5
title: 'fix(auth): a full key cache overwrites its first entry and cuts off live neighbours'
status: todo
type: bug
priority: high
tags:
    - area::auth
    - effort::S
created_at: 2026-12-25T00:54:02Z
updated_at: 2026-12-25T00:54:02Z
---

🤖 Found while measuring design 65. Simulation only.

`OgmAuth::cache_neighbor` (`libs/wayfinder/src/auth/pairwise.rs`) stores a key for every originator whose advert verifies, not only direct neighbours. When full it overwrites `neighbors[0]`. The nRF and ESP boards hold 16, the STM32 boards 8, so a mesh with certificates passes the limit at 18 and 10 radios. A direct neighbour whose key is not held cannot exchange directed frames, although its adverts still install routes.

30 radios, every one with the small cache, powered on over 30 s (6 seeds): 25% of packets inside the mesh arrive with 16 keys and 8% with 8, against 100% when all the keys fit.

**Fix tried:** when full, drop the key least recently used to tag or verify a directed frame, never-used ones first. 100% with 16 keys, 97% with 8. No extra slots needed. The prototype is `note_key_used` and the eviction in `cache_neighbor` on `claude/project-thread-9jda7c` (`0e8496ab`), switched on by `WF_LRU`.

**Still to decide:**
- With `lazy_cert_distribution` a node needs the key of every originator to verify its adverts, so this is not enough there.
- `cache_neighbor` documents why evicting a live member matters (an address can be claimed again). Check that the new rule does not make that easier.
- A key for a neighbour that has left stays "used". It should age out.
