---
# wf-x7un
title: 'fix(routing): one frame of an unknown packet type multiplies without end on an open mesh'
status: completed
type: bug
priority: critical
tags:
    - area::routing
    - type::security
created_at: 2026-12-22T04:38:18Z
updated_at: 2026-12-22T04:38:18Z
---

Found by feeding damaged frames to simulated meshes and counting what came back out.

**What happened.** The engine routed a BATMAN packet type it did not know by its link destination, so that a newer peer's packets could still cross an older node. That path checked no hop limit, because it cannot read one. The router also exempted those frames from its rule against acting on a frame merely overheard. So on a shared medium (LoRa, 802.15.4, BLE, raw Ethernet) every node that overheard one and had a route to its destination re-sent it, and every node that overheard *that* did the same.

One 30-byte frame, nodes all in range of each other, copies sent per round:

| nodes | round 1 | round 5 | round 10 |
|---|---|---|---|
| 3 | 2 | 2 | 2, for ever |
| 4 | 3 | 48 | 1,536 |
| 5 | 4 | 324 | 78,732 |
| 6 | 5 | 1,280 | 1,310,720 |

It needs no attacker. A node with newer software would start it by sending a neighbour a packet type the others predate. An authenticated mesh was not affected: the pairwise-tag check drops such a frame before the router sees it.

The compatibility it was for did not work past one relay either. Forwarding rewrote the link destination to the next hop, which then took the frame as its own and handed the raw packet to its host as Ethernet.

## Summary of Changes

A packet type this build does not know is dropped, neither relayed nor delivered to the host. `RoutingAction::ForwardTo` had no other user and is gone.
