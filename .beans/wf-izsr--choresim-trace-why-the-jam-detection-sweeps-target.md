---
# wf-izsr
title: 'chore(sim): trace why the jam detection sweep''s target hold fell from 80-91% to 45-50% since #299'
status: todo
type: task
priority: low
tags:
    - agent::ml
created_at: 2027-01-02T16:44:24Z
updated_at: 2027-01-02T16:44:24Z
---

Between #299 (2026-12-11) and #784, jam_detect_sweep's target hold fell from 80-91% to 45-50%, targets' median records before the event from 8-9 to 5, and half-silent detection of partly jammed radios from 69-75% to 31-34%. Sample counts are identical (156,190 / 2,880 / 4,040), so fields and labels are unchanged. Timing is ruled out: tick timing on the #784 build gives nearly the same table. Candidates: #650 (channel.py / randomise.py: fewer marginal links heard), #502 (echo ranking: an originator record may drop its direct path while the neighbour is still heard, and link_age_ms, sim/src/wayfinder_sim/scenario.py:1708-1715, counts only direct paths), or another router purge change. To trace it, run a few seeds at the commits either side of #502 and #650 and name the cause in the sweep's docstring. If it is #502, the sweep's yardstick is the path eviction and not silence, and design 53 §4.2's per-row time should be measured too.
