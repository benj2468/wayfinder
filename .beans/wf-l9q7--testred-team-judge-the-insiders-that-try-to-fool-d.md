---
# wf-l9q7
title: 'test(red-team): judge the insiders that try to fool delivery reports'
status: completed
type: task
priority: normal
tags:
    - type::security
    - agent::security
    - area::sim
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-29T22:03:34Z
parent: wf-7m5g
---

PR G of design 46 §9.4: header-only forwarding, replay and the report-path dropper in `sim/scenarios/red_team.py`, and S.4 re-judged (§7.4).

Replay is `Simulation.replay`. It also gets a packet handed to the destination's host twice, on a signed mesh too: wf-7yh3 asks whether that is accepted.

## Summary of Changes

`sim/scenarios/red_team.py` runs six more cases, all in `ATTACKS`, with their verdicts in `sim/tests/test_red_team.py`'s `BASELINE` and the reasons in design 09 §8.15 and §8.16:

- Selective forwarding, re-judged with every link tracking its data: still `GAP`. The alarm names the relay after 8.0 s, the route stays and nothing is delivered. The same with tracking off is its own case, `GAP` with no alarm.
- Junk forwarding, and replays over a dropper: `HELD`. Neither hides the dropping.
- The report-path dropper, and replays that hold all 32 of the destination's rows: `BY DESIGN`. An honest hop is blamed, but no route moves and no data is lost. Both turn to `GAP` if that stops being true.
- A recorded packet sent again to the destination's host: `GAP` until wf-7yh3 is decided.
