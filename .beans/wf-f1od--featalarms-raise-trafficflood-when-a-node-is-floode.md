---
# wf-f1od
title: 'feat(alarms): raise TrafficFlood when a node is flooded'
status: draft
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-23T21:30:00Z
updated_at: 2026-12-31T13:53:59Z
---

`AlarmKind::TrafficFlood` is defined and displayed, but nothing raises it. PR 525 first did, and its review took it out for two reasons. That version is in the PR's history, commit 1cfe931e (`most_control_frames` in `libs/wayfinder/src/load.rs`).

It compared the control frames an interface received over 10 s with what the interface's own OGM schedule allows, times the neighbours heard there and the originators known.

- **It raised a false alarm on an honest mesh.** A re-flood follows the originator's schedule and not the receiving link's. With an `i_min` of 30 s, a neighbour relaying one OGM a second from each of 5 originators was over the limit. That is a slow LoRa link behind a gateway to a faster segment.
- **A flooder could raise its own limit.** Neighbours and originators were counted from unauthenticated frames, so varying the source and originator addresses raised the limit up to the tables' capacity.

To decide first: whose schedule bounds a relayed OGM, and what can be counted that an outsider cannot inflate.
