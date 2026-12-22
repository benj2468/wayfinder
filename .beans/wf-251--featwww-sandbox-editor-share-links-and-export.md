---
# wf-251
title: 'feat(www): sandbox editor, share links and export (design 42, phase 4)'
status: completed
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-06T21:13:54Z
updated_at: 2026-12-18T05:06:50Z
blocked_by:
    - wf-250
---

Design: [`docs/design/42-browser-simulation-sandbox.md`](https://github.com/benj2468/wayfinder/blob/main/docs/design/42-browser-simulation-sandbox.md) (#238).

Depends on wf-250.

**Scope** (§3.3–§3.4): place/drag/delete nodes, streams and jammers; kill/revive events from a popover; share as `#s=` (deflate-raw + base64url, validated, with a fallback to the default preset and a note); export the scenario JSON as a download. Once this ships, the landing page's nav gets a sandbox link (§9 decision 3).

---

_Migrated from GitHub issue #251 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

Shipped in three PRs on `/sim/sandbox/`:

- #375: Share link (`#s=`, deflate-raw + base64url, validated, falling back to the default preset with the reason) and Export JSON.
- #382: place, drag and delete nodes and jammers; the Blank field.
- The third PR: the Add stream tool (click a source, then a destination), an inspector under the field for a node's power-off/power-on events and its streams, and a jammer's on/off times; the landing page's nav links the sandbox. Design 42 §9 decisions 18–21.
