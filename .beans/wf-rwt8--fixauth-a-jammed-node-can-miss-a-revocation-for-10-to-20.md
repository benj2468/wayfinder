---
# wf-rwt8
title: 'fix(auth): a node jammed through a revocation can lack it for 10 to 20 minutes on lora'
status: completed
type: bug
priority: normal
tags:
    - area::auth
    - type::security
created_at: 2026-12-27T15:50:00Z
updated_at: 2026-12-27T19:00:00Z
---

On LoRa, about 8% of nodes that were jammed while a revocation spread still accept the revoked member two minutes after the jam ends, and 2% after ten minutes. All learn it in the end.

**Cause.** The neighbour sees from the node's hash that it lacks the record and sends it again, in one advert each time, but waits twice as long after every try: 1, 2, 4, 8, 16, 32 `i_max` (`offered` in `libs/wayfinder/src/auth/set_hash.rs`, design 68 §3.4). It cannot tell a try that was lost from one that did not help. Tries made during the jam already lengthen the waits, and on this busy channel many later ones collide too. After four losses in a row the next try is more than five minutes away.

**Measured** on `main` at `0521391f`, with the red-team LoRa case (`i_max` 10 s, 30 s jam), 1,000 seeds each, from the end of the jam:

| Jammer | lack it after 125 s | after 600 s |
| --- | --- | --- |
| reactive | 7.7% | 2.1% |
| pulsed | 7.8% | 1.9% |
| spread | 7.7% | 2.1% |

The median is 16 s. The 21 reactive runs over 600 s learned it after 636 to 1,308 s. In one of them the tries left 12, 39, 84, 171 and 334 s after the jam, and all were lost. First seen by the thread that checked PR 596: 1.6% of 12,000 seeds.

**What a fix has to weigh.** The growing waits are what keeps a neighbour that never agrees from costing airtime for good. Two ideas, neither tried: send each late try in two adverts, or start the waits again when a neighbour is heard after a silence. The second gives an outsider with recorded adverts a way to restart them, which the limit per link would have to bound.

The six red-team cases judge seed 0 alone, so they pass or fail with that draw.

## Summary of Changes

The first six waits between two offers are one `i_max` each, and only then does each wait double (design 68 §4.2). Of 1,000 reactively jammed runs, 4 lack the revocation 125 s after the jam (77 before) and none after 600 s (21 before). Airtime in ordinary runs does not change. Simulation only.

These runs, like the times in the title and above, have an `i_max` of 10 s and one record. The LoRa boards run 128 s, so there 125 s is about 27 minutes and 600 s about 2 hours (scaled, not measured). The gain shrinks as the set grows, to nothing at about 32 records, where the limit for each link decides.
