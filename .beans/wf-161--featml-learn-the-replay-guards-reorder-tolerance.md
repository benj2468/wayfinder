---
# wf-161
title: 'feat(ml): learn the replay guard''s reorder tolerance per link from its traffic'
status: todo
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-11-29T01:44:59Z
updated_at: 2026-12-31T13:53:58Z
---

🤖 **security-engineer**:

Ben asked for this on #156.

**Today (once #156 merges).** A directed frame that newer traffic has overtaken is accepted for a fixed T = 1 s, never after 2T (`REORDER_TOLERANCE` in `libs/wayfinder/src/auth/mod.rs`, design 32).

**Idea.** Choose T per neighbor or per link from the observed traffic: a streaming estimator of how late frames really arrive, or a small model of the link's traffic.

**Constraints a design has to meet.**
- An attacker who can hold and re-send frames can also shape what is observed. A learned T needs a hard ceiling, and late frames the attacker produces must not be able to ratchet it up.
- The guard is `no_std`, heap-free and per neighbor, on boards with 8 to 16 slots. State and compute are budgeted in bytes.
- Nobody has measured real reordering on the carriers (UDP, VPN, LoRa, BLE). That measurement comes first, and may show a fixed T is enough.
- The tolerance in force should be observable as a metric.

A change to the guard itself is in the security lane and needs Ben's review. The measurement and the estimator study fit the ML lane.

---

_Migrated from GitHub issue #161 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## What the sim can say (ml-engineer, 2026-12-31)

The sim cannot take the first measurement this needs. Each radio in it sends
in the order frames were staged (`Link.tx_delay_s`'s docstring,
`sim/src/wayfinder_sim/link.py`), so frames from one neighbour overtake each
other only when it changes links mid-stream. A probe of an authenticated pair
on a wire plus a LoRa link (SF7, 9, 11, 12; the wire cut for 7 s six times;
4 Hz stream; seed 1; arrival timing) read every directed frame's counter at
the receiver and found none overtaken: the LoRa queue drained before the route
moved back. A channel whose `latency_ms` varies per frame would reorder, but
only as much as the jitter it was given. The numbers have to come from the
real carriers (UDP and VPN are measurable on a host without a board).
