---
# wf-k7pz
title: 'feat(ping): size a probe past 64 bytes to test a link at its full frame'
status: todo
type: feature
priority: normal
tags:
    - area::routing
created_at: 2026-12-21T23:24:06Z
updated_at: 2026-12-21T23:24:06Z
---

Found while writing the ESP-NOW board test (wf-65, design 38 §10).

`wayfinderctl ping --size N` says it sizes a probe "against a link's MTU", but the node clamps `N` to `MAX_PING_PAYLOAD` = 64 (`libs/wayfinder/src/ping.rs`) without refusing it. A `--size 400` run gets replies and proves nothing about 400 bytes; only the banner's byte count shows the clamp. So no command can send a unicast over 250 bytes across an ESP-NOW link, which is the one thing its v2 frame format relies on that the broadcast bring-up probe does not cover.

The cap is deliberate in two places: it bounds what a node emits, and what a stranger's echo request can make it echo back. So this needs a decision, not just a bigger number:

- [ ] choose a larger bound (for example from the egress link's `max_frame_len`) that keeps the echo side bounded against a stranger
- [ ] have `wayfinderctl ping` say when the node used a smaller size than asked
- [ ] then add the large unicast back to design 38 §10 step 3
