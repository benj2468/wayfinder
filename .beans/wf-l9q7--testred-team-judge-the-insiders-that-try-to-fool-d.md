---
# wf-l9q7
title: 'test(red-team): judge the insiders that try to fool delivery reports'
status: todo
type: task
priority: normal
tags:
    - type::security
    - agent::security
    - area::sim
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-28T03:35:56Z
parent: wf-7m5g
blocked_by:
    - wf-wjq8
---

PR G of design 46 §9.4: header-only forwarding, replay and the report-path dropper in `sim/scenarios/red_team.py`, and S.4 re-judged (§7.4).

Replay is `Simulation.replay`. It also gets a packet handed to the destination's host twice, on a signed mesh too: wf-7yh3 asks whether that is accepted.
