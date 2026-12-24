---
# wf-axgk
title: 'fix(batman): multicast memberships of departed and revoked nodes are never removed'
status: completed
type: bug
priority: high
tags:
    - area::routing
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:31:10Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `a_departed_node_is_no_longer_a_multicast_listener` in `libs/batman/src/engine.rs`.

**Where.** `libs/batman/src/engine.rs:936`, `purge_stale`; `mcast_members` changes only in `update_mcast_membership` and `reset`.

**Cases.**
- The only listener of a group is switched off: frames keep going to its MAC as unicast, and the zero-listener flood is never used.
- Departed listeners push the count over `MCAST_FANOUT`, and the plan becomes a flood.
- The table fills with dead pairs, and a new listener is silently not recorded.

**Smallest fix.** After `purge_stale` retains the live originators, retain only the members that still have a record.

## Summary of Changes

`purge_stale` drops the multicast memberships of every originator that no longer has a record.
