---
# wf-k3y5
title: 'fix(auth): a full key cache overwrites its first entry and cuts off live neighbours'
status: completed
type: bug
priority: high
tags:
    - area::auth
    - effort::S
created_at: 2026-12-25T00:54:02Z
updated_at: 2026-12-25T01:15:58Z
---

🤖 Found while measuring design 65. Simulation only.

`OgmAuth::cache_neighbor` (`libs/wayfinder/src/auth/pairwise.rs`) stores a key for every originator whose advert verifies, not only direct neighbours. When full it overwrites `neighbors[0]`. The nRF and ESP boards hold 16, the STM32 boards 8, so a mesh with certificates passes the limit at 18 and 10 radios. A direct neighbour whose key is not held cannot exchange directed frames, although its adverts still install routes.

30 radios, every one with the small cache, powered on over 30 s (6 seeds): 25% of packets inside the mesh arrive with 16 keys and 8% with 8, against 100% when all the keys fit.

**Fix tried:** when full, drop the key least recently used to tag or verify a directed frame, never-used ones first. 100% with 16 keys, 97% with 8. No extra slots needed. The prototype is `note_key_used` and the eviction in `cache_neighbor` on `claude/project-thread-9jda7c` (`0e8496ab`), switched on by `WF_LRU`.

**Still to decide:**
- With `lazy_cert_distribution` a node needs the key of every originator to verify its adverts, so this is not enough there.
- `cache_neighbor` documents why evicting a live member matters (an address can be claimed again). Check that the new rule does not make that easier.
- A key for a neighbour that has left stays "used". It should age out.

## Summary of Changes

When the cache is full, `cache_neighbor` (`libs/wayfinder/src/auth/pairwise.rs:760`) displaces the key cached longest ago among those not held. With every key held a newcomer is refused.

A neighbour's key is held for one proof lifetime after it answers a challenge (`auth/proof.rs:266`), and each directed frame accepted from it renews a hold that is running (`pairwise.rs:239`). The router sets that time from its OGM schedule (`set_auth_time`, `libs/wayfinder/src/lib.rs:4030`). A neighbour this node does not route through would never be challenged, so its frames prompt a challenge when the cache is full (`poll_challenge`, `lib.rs`).

A frame cannot start a hold, because a recording of one verifies again once its sender's replay row has been reused. Neither can sending to a neighbour (the prototype counted it), nor a keep-alive.

A neighbour whose key is not held is passed over when challenges go out, and is not charged an attempt (`poll_challenge`). Before, the attempt failed but still doubled its backoff, so its key had come and gone again before the next one.

Simulated: 30 radios on a jittered grid, 6 seeds. 8 keys: 96.8 to 99.9%, mean 98.9% (main 14 and 16%, 2 seeds). Without the change to who is challenged: 82 to 96%, mean 91%. 16 keys: 99.9 to 100% (main 20 to 30%, 4 seeds). Scripts: `wf-k3y5/` on `claude/project-thread-2ax8ea` (`e6827930`). A second harness, with other layouts and with switches for each rule, is `key-cache/` on `agent/security/key-cache-measurements`.

The points left to decide:

- **Lazy certificates:** not fixed, now wf-22cc, with the tracked-traffic half.
- **Claiming an address again:** not easier. An address opens up only when its key is displaced, and a held key cannot be. A new identity at the address does not inherit the hold.
- **Ageing out:** a silent neighbour loses its hold after one proof lifetime (60 s on the nRF and ESP boards, 384 s on the STM32 ones).
