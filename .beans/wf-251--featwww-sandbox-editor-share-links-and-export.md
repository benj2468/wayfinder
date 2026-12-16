---
# wf-251
title: 'feat(www): sandbox editor, share links and export (design 42, phase 4)'
status: todo
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-06T21:13:54Z
updated_at: 2026-12-16T04:20:10Z
blocked_by:
    - wf-250
---

Design: [`docs/design/42-browser-simulation-sandbox.md`](https://github.com/benj2468/wayfinder/blob/main/docs/design/42-browser-simulation-sandbox.md) (#238).

Depends on wf-250.

**Scope** (§3.3–§3.4): place/drag/delete nodes, streams and jammers; kill/revive events from a popover; share as `#s=` (deflate-raw + base64url, validated, with a fallback to the default preset and a note); export the scenario JSON as a download. Once this ships, the landing page's nav gets a sandbox link (§9 decision 3).

---

_Migrated from GitHub issue [#251](https://github.com/benj2468/wayfinder/issues/251), opened by benj2468._
