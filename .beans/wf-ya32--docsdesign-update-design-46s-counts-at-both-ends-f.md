---
# wf-ya32
title: 'docs(design): update design 46''s counts-at-both-ends figures to the re-measured insider_locate tables'
status: completed
type: task
priority: low
tags:
    - agent::routing
created_at: 2026-12-31T22:00:14Z
updated_at: 2027-01-02T06:26:09Z
---

Design 46's §3 option table (docs/design/46-end-to-end-delivery-reports.md:549-550) says counts at both ends catch 100% of selective forwarders and 88-90% of grayholes and blame an honest relay in 0-11% of attacked meshes, and the source's counts only blame one in 13-44%. Those figures come from ml/README.md's oldest insider_locate tables. Re-measured at 6e0c9223 on a fresh wayfinder_py (wf-g1he), counts catch 98-100% / 92-98% and blame an honest relay in 5-35%, and reports blame one in 41-62%. The recommendation (counts beat reports on honest relays blamed) still holds; only the numbers are stale.

## Summary of Changes

Design 46 §3.2's option table (`docs/design/46-end-to-end-delivery-reports.md:549-550`) now quotes `ml/README.md`'s fresh table (6e0c9223, wf-g1he): counts at both ends catch 98–100% of selective forwarders and 92–98% of grayholes and blame an honest relay in 5–35% of attacked meshes; the source's reports catch 88–100% and blame one in 41–62%. The recommendation is unchanged.
