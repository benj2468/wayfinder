---
# wf-chj7
title: 'test(red-team): draw the ogm schedule of the wormhole and jammed-revocation seeds'
status: todo
type: task
priority: normal
tags:
    - area::sim
    - type::security
created_at: 2026-12-27T19:13:55Z
updated_at: 2026-12-27T19:13:55Z
---

🤖 **security-engineer**: left over from wf-94t4. Do it once #596 is on main, which rewrites both.

`_wormhole_run` and `_jammed_revocation_run` in `sim/scenarios/red_team.py` are judged over seeds on #596, but build their mesh with `mesh()`, so every seed runs the members on one OGM schedule. Pass `mesh(seed)`, as `_outsider_run` does, add both to `test_each_seed_draws_its_members_an_ogm_schedule`, and check that the verdicts and the limit of 5 late seeds in 20 hold. Not measured yet.
