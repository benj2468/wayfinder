---
# wf-r3sw
title: 'chore(sim): redo the reroute sweep''s written loss figures'
status: todo
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T22:45:00Z
updated_at: 2026-12-22T22:45:00Z
---

The loss figures in `sim/scenarios/reroute_sweep.py`'s docstring were measured before design 34 (wf-166) ranked late paths last, and before design 41 (wf-227) ranked paths by reception. Re-run the sweep once both are on `main`, replace the figures and the sentences that explain them by #166 and #227, and drop the note at the top of that passage.

Seeds 3 and 29, which the docstring names as #166 cases, lose no packet to the dead relay with design 34 in (checked 2026-12-22, `lost_after["to_dead_relay"]` is 0 on both). The published caption no longer names #166.
