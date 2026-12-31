---
# wf-j9br
title: 'test(sim): check design 73 step 1 in the red team, with a forger that writes the mark'
status: todo
type: task
tags:
    - agent::ml
created_at: 2026-12-31T15:05:38Z
updated_at: 2026-12-31T15:05:38Z
---

Design 73 §10: with step 1 built (wf-rjwp), sim/scenarios/red_team.py's attack_wormhole_beside_a_medium_path should turn HELD. _forge_a_route_given_up must write the mark (RouteVia version 0x80 | the low 7 bits of the honest neighbour's last address byte) or the forged case turns HELD for the wrong reason; it should stay GAP until step 2 (wf-3vay). attack_wormhole_joins_the_honest_way_twice should improve and stay GAP (wf-121). Rebuild wayfinder_py first (uv sync --reinstall-package wayfinder-py). If the medium-path case does not turn HELD, file a routing bug with the seed and numbers.
