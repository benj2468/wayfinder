---
# wf-upty
title: 'test(red-team): measure what the node behind a vouched-for victim sees of a forged route given up'
status: todo
type: task
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T06:07:59Z
updated_at: 2027-01-01T06:07:59Z
---

Design 73 step 2 (PR #726) protects the asking node's own forwarding: `note_route_vouch` (libs/batman/src/engine.rs) clears the forged mark on the asker's path but does not re-flood the number. When the router's hold has already passed the forged copy on, the asker's neighbours get its route at TQ 0 / given up for that number, and in the wf-121 wormhole attack every number is forged, so this can repeat each number. The red-team cases `attack_wormhole_forges_a_route_given_up` and `attack_wormhole_forges_a_route_that_says_nothing` measure only field -> hq.

Do: add a delivery measurement from a node behind `field` (one hop further from hq) to both cases in sim/scenarios/red_team.py, seeds 0 to 9, against main with step 2. If it delivers clearly less than field itself, file the routing half for agent::routing: re-flood (or refresh the held re-flood of) the vouched number in `note_route_vouch`. Tagged security because the measurement is the red-team battery's; the fix, if one is needed, is the engine's.
