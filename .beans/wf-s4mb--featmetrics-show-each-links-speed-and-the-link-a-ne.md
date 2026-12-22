---
# wf-s4mb
title: "feat(metrics): show each link's speed and the link a neighbour is sent to on"
status: todo
type: feature
priority: normal
tags:
    - area::routing
    - area::mgmt
created_at: 2026-12-22T00:20:00Z
updated_at: 2026-12-22T00:20:00Z
---

🤖 Follow-up to wf-k7rq (design 52).

A node now sends to a neighbour over the faster of two links. `CentralRouter::link_speed` holds the speed each link is taken to have, but no management request reports it, so an operator cannot see that a link was declared `medium` when they expected `fast`.

- Add the speed to the per-interface rows, through the TUI, dashboard and `wayfinderctl` (the `add-metric` skill).
- On the link-quality view, mark which row carries the neighbour's traffic and how long ago each was heard.
- The simulator's links are all `medium` today: `wayfinder-py`'s `Driver` has no way to set a speed. A LoRa and Wi-Fi scenario needs one.
