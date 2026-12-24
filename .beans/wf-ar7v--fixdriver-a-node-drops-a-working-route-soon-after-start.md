---
# wf-ar7v
title: 'fix(driver): a node drops a working route soon after start, with nothing lost'
status: completed
type: bug
priority: high
tags:
    - area::driver
    - area::routing
created_at: 2026-12-22T17:45:00Z
updated_at: 2026-12-22T17:45:00Z
---

🤖 **routing-engineer**: found while testing wf-r2mc.

Both drivers read the clock, wait for a frame, and then handle the frame at the time read before the wait. So each OGM was dated up to a whole wait too early. That uses up part of the silence a route is allowed, and it distorts the interval learned from the gaps between OGMs. While Trickle backs off after a start the waits double, and the route could expire before the next OGM arrived, although none was lost.

wf-q7ne is the related case where an OGM really is lost. This does not fix that one.

## Summary of Changes

Both drivers read the clock again after the wait, and do everything after it at that time. 40 pairs of nodes on loopback UDP, 90 s, twice: 32 of 160 nodes lost and relearned their only route before, none after.
