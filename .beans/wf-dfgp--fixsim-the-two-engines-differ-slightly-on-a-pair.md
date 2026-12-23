---
# wf-dfgp
title: 'fix(sim): the two engines differ slightly on a pair that does not listen first'
status: todo
type: bug
priority: low
tags:
    - 'area::sim'
created_at: 2026-12-22T18:30:00Z
updated_at: 2026-12-22T18:30:00Z
---

🤖 **ml-engineer**: found while checking the shared scenes of design 56 over more seeds.

On `libs/wayfinder-sandbox/tests/parity/two-way-deaf.json` (two nodes streaming at each other, no `csma`, `tx_delay_ms` 0) the Python engine delivers 0.085 and the sandbox 0.100, means of 80 seeds with standard errors of 0.002 and 0.003. That is too far apart to be chance. The five scenes with `csma` agree within chance over the same 80 seeds, so it is in the older path, or in something `csma` hides.

The cause is not known. One difference to check first: Python hands the router whole milliseconds (`_tick_node`), the sandbox microseconds. The scene's band covers both engines, so no test fails.
