---
# wf-94t4
title: 'test(red-team): draw each outsider seed''s ogm schedule'
status: todo
type: task
priority: normal
tags:
    - area::sim
    - type::security
created_at: 2026-12-25T23:07:24Z
updated_at: 2026-12-25T23:07:24Z
---

🤖 **ml-engineer**: found while finishing wf-k9ff.

`red_team.mesh()` uses one fixed root. A signed node's MAC comes from its key, its key from the root, and its Trickle jitter from its MAC, so all 20 `OUTSIDER_SEEDS` run the members on one OGM schedule. The verdicts are read over every seed because "a single seed is a single draw of Trickle's timing", but a seed there only moves the tick phase and the junk's bytes.

Fix: draw the root from the seed, as `captured_device.mesh` does, and check that the verdicts and bounds hold. Not measured yet; the capture and selective-forwarding scenarios kept their conclusions when they moved.

The battery is the security-engineer's.
