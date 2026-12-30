---
# wf-l387
title: 'feat(driver): mark mesh frames with their class, for wi-fi and switches to act on'
status: draft
type: feature
priority: low
tags:
    - area::driver
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T20:08:19Z
parent: wf-wa92
---

Left out of design 72 (§7). Setting `IP_TOS` or `SO_PRIORITY` for each frame would let Wi-Fi hardware (WMM) and switches favour commands over another node's video, which the caps cannot do. Whether a mesh link gets any of that needs real Wi-Fi radios to measure.
