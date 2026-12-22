---
# wf-f1ow
title: 'feat(sim): give a stream a packet size and report latency percentiles'
status: todo
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T04:15:00Z
updated_at: 2026-12-22T04:15:00Z
---

Every `Simulation.stream` packet is 12 bytes (`traffic.encode_payload`), so no scenario can load a link the way a camera does, and none can show a video stream delaying commands. Add a payload size (and a burst shape for video frames), and median, p95 and p99 latency on `Flow`.

It is the repeatable half of the commands-against-video measurement, whose live half is wf-r2dm (filed in #452), and the "before" number for traffic classes (wf-wa92).
