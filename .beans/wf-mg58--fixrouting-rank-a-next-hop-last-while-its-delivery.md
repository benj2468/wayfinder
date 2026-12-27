---
# wf-mg58
title: 'fix(routing): rank a next hop last while its delivery alarm is up'
status: todo
type: bug
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-27T16:05:37Z
updated_at: 2026-12-27T16:05:37Z
parent: wf-7m5g
---

Build `docs/design/71-route-around-failing-hops.md`, once its PR has merged: §3 is the rule, §10 the tests and files. It gives back 5 to 10 points of the delivery wf-an5z loses to captured relays. The loop rule in §3 is part of it: without it, nodes that share a failing relay loop their data.

Start after #596 if that is still open: both change `select_path`.

Then ask the ml-engineer to measure the built router, and close wf-an5z on the result. The random fields alone are not enough, since they showed neither problem the reviews found. The run must include:

- the fields of design 71 §4, to 240 s
- the shared relay: three to six senders behind one relay, with reports lost and with a relay that loses 60% by chance. Count radio sends per packet and loops
- the waiting dropper, which passes reports only after it has carried 40 frames, and drops 25%
- the dropper that loses 3, and 4, of every 8 frames by number

The ml-engineer has offered to add these to `sim/` (#621).
