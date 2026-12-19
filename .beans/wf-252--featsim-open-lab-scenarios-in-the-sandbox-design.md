---
# wf-252
title: 'feat(sim): open lab scenarios in the sandbox (design 42, phase 5)'
status: completed
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-06T21:13:56Z
updated_at: 2026-12-19T01:24:04Z
blocked_by:
    - wf-249
    - wf-250
---

Design: [`docs/design/42-browser-simulation-sandbox.md`](https://github.com/benj2468/wayfinder/blob/main/docs/design/42-browser-simulation-sandbox.md) (#238).

Depends on wf-249 and wf-250.

**Scope** (§3.3, §4): lab scenarios whose topology fits the format (failover first) also export `<slug>.scenario.json`, built from their `showcase.Setup` positions, and their lab section gets an "Open in sandbox" link.

---

_Migrated from GitHub issue #252 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

The failover scenario publishes its experiment as a sandbox scenario in its
result (`Showcase.sandbox`, validated by `wayfinder_sim.sandbox.parse`), the
lab's section links it to `/sim/sandbox/?lab=failover`, and the sandbox page
opens a `?lab=<slug>` link by fetching `/sim/data/<slug>.json` (`labSource`,
`labScenario` in `share.js`). Design 42 §9 items 22–24 record why the
scenario rides in the result rather than a `<slug>.scenario.json`, and why
only failover publishes one.
