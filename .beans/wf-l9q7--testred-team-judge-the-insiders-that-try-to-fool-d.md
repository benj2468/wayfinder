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
updated_at: 2026-12-29T01:12:03Z
parent: wf-7m5g
---

PR G of design 46 §9.4: header-only forwarding, replay and the report-path dropper in `sim/scenarios/red_team.py`, and S.4 re-judged (§7.4).

Replay is `Simulation.replay`. It also gets a packet handed to the destination's host twice, on a signed mesh too: wf-7yh3 asks whether that is accepted.
