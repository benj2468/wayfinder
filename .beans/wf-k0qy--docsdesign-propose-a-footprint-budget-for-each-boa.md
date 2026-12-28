---
# wf-k0qy
title: 'docs(design): propose a footprint budget for each board'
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

A design doc (`Status: Proposed`): the flash, statics and stack each board should stay under, and why. The gate exists (`scripts/footprint-budget.toml`, checked in CI), but its numbers are a tripwire set at each board's size plus about 10%, not a decision. Once Ben accepts the doc, the budgets move.

Was P.6 of the agent roadmap.
