---
# wf-r3sw
title: 'chore(sim): redo the reroute sweep''s written loss figures'
status: completed
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-22T22:45:00Z
updated_at: 2026-12-23T04:15:52Z
---

The loss figures in `sim/scenarios/reroute_sweep.py`'s docstring were measured before design 34 (wf-166) ranked late paths last, and before design 41 (wf-227) ranked paths by reception. Re-run the sweep once both are on `main`, replace the figures and the sentences that explain them by #166 and #227, and drop the note at the top of that passage.

Seeds 3 and 29, which the docstring names as #166 cases, lose no packet to the dead relay with design 34 in (checked 2026-12-22, `lost_after["to_dead_relay"]` is 0 on both). The published caption no longer names #166.

## Summary of Changes

Re-ran the sweep on main at 5fdb215 (designs 34 and 41 in) and replaced the docstring's loss figures in `sim/scenarios/reroute_sweep.py` and the showcase method text's hard-coded ordering of loss causes. No packet is lost to the dead relay under any setting any more; the #166 and #227 explanations are gone. Two findings the new figures raise are filed as wf-aikq and wf-w0xy.
