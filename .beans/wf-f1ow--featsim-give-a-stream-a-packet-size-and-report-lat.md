---
# wf-f1ow
title: 'feat(sim): give a stream a packet size and report latency percentiles'
status: completed
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-22T04:15:00Z
updated_at: 2026-12-31T18:08:12Z
---

Every `Simulation.stream` packet is 12 bytes (`traffic.encode_payload`), so no scenario can load a link the way a camera does, and none can show a video stream delaying commands. Add a payload size (and a burst shape for video frames), and median, p95 and p99 latency on `Flow`.

It is the repeatable half of the commands-against-video measurement, whose live half is wf-r2dm (filed in #452), and the "before" number for traffic classes (wf-wa92).

## Summary of Changes

`Simulation.stream` takes `payload_bytes` (the mark padded with zeros, 12 bytes
by default so no scenario's traffic changes) and `burst` (packets sent together
at each instant). `Flow.latency_quantile_s(q)` gives median, p95 and p99 by
nearest rank. Called by `Simulation._stream_proc`
(`sim/src/wayfinder_sim/scenario.py`), which pads and bursts, and by
`_drain_local`, which now recognises a padded packet through
`traffic.decode_payload`. The commands-against-video measurement itself is
wf-ojcq.
