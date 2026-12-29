---
# wf-anmm
title: 'fix(driver): a lazy node with 10 or more joined groups sends no revocation over ble'
status: completed
type: bug
priority: normal
tags:
    - area::auth
created_at: 2026-12-25T21:20:57Z
updated_at: 2026-12-25T21:20:57Z
---

A node with lazy certificates and 10 or more joined multicast groups never sends a revocation of its own over a BLE link, and logs nothing about it.

**Cause.** BLE's 270 B frame cap leaves 256 B of payload. A lazy advert is 98 B, a revocation record 96 B, and the multicast record 4 B plus 6 B per joined group. At 9 groups that is 252 B; at 10 it is 258 B, so `augment_ogm_lazy` leaves the revocation out of every advert.

**Measured** on #584 with a throwaway test on `poll_due_ogms`: one interface capped at 270 B, one pending revocation, 20 s of adverts, 0 to 16 groups. With 0 to 9 groups, 6 of 24 adverts carried the record; with 10 to 16, none did. Found by the security-engineer in review of #584.

Not a regression: before #584 the link refused such an advert whole. A node with full certificates never has room, whatever its groups, and `wayfinder-tap` warns about that one at startup (design 45 §3.6).

**What a fix has to avoid.** Leaving the multicast record out of one advert to make room is not free: a neighbour treats each advert as the node's whole group list and drops the groups at once when the record is missing (`update_mcast_membership`, `libs/batman/src/engine.rs`). The least a fix should do is report the state to the operator, as `wayfinder-tap` does for full certificates.

## Summary of Changes

Every second OGM of a node that owes a revocation leaves its groups out if the record does not fit beside them, and says so, so neighbours keep the groups they know (design 45 §3.7). `a_revocation_crosses_a_capped_link_from_a_node_in_many_groups` checks 10 and 16 groups.
