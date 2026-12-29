---
# wf-vwsb
title: 'task(footprint): count an idle node''s wake-ups'
status: todo
type: task
priority: normal
tags:
    - agent::footprint
    - type::footprint
    - area::embedded
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-28T03:35:56Z
---

For each board's default config, list every timer the node arms with no traffic (Trickle, keep-alives, table ageing, polling loops), and the wake-ups per minute they add up to. The question is what keeps the core out of sleep, and which of it is necessary.

Ends in a bean per finding worth acting on, each with its number and an owner, never in a code change.

Was P.3 of the agent roadmap.
