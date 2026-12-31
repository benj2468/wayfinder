---
# wf-844z
title: 'feat(design): keep Trickle resets from making a bad network worse'
status: draft
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-31T13:50:26Z
updated_at: 2026-12-31T14:10:29Z
---

The Trickle timer that paces OGMs (`libs/batman/src/trickle.rs`) resets to `i_min` on any inconsistency: a new originator, a lost route, or a change to this node's own multicast groups. On a congested or lossy network that can feed itself:

1. Collisions lose OGMs.
2. Routes time out.
3. Every node that lost a route resets to `i_min`, often at the same moment.
4. More OGMs go on the air, so more collide, so more routes time out.

So recovery can keep the network in the bad state it is recovering from. Removing lazy certificates (wf-xz06) makes each OGM 156 B bigger and strengthens the loop. The goal: when the network is bad, recover with backoff instead of immediately pushing it into a worse state.

**The design should answer:**
- Whether the loop happens. Build a sim scene with a congested channel and a network that comes back after an outage. Measure the OGM rate and delivery over time, and check whether the network settles or stays saturated. No current sim measures recovery from congestion; design 39 and wf-mxdr count outages only.
- Which inconsistencies must reset the timer, and which only should. A lost route on a lossy link may be a symptom of load, not of a change.
- Ways to bound resets, for example: a cap on how often a node may reset per interval; exponential backoff on repeated resets; not resetting on a lost route while the link's loss rate is high; RFC 6206's redundancy suppression is not available, since every node must send its own OGM.
- What each option costs in convergence time on a healthy network after a real topology change.

Look at the other recovery traffic too (fetches, re-announcements), so that no recovery path bursts without backoff.
