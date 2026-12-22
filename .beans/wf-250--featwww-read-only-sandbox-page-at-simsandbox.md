---
# wf-250
title: 'feat(www): read-only sandbox page at /sim/sandbox/ (design 42, phase 3)'
status: completed
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-06T21:13:53Z
updated_at: 2026-12-17T04:43:15Z
blocked_by:
    - wf-248
---

Design: [`docs/design/42-browser-simulation-sandbox.md`](https://github.com/benj2468/wayfinder/blob/main/docs/design/42-browser-simulation-sandbox.md) (#238).

Depends on wf-248.

**Scope** (§3.4–§3.6): wasm-bindgen bindings, a Web Worker, and `/sim/sandbox/` with presets (failover grid by default), play/pause/speed/seed, a live view and two live charts. No editing yet. Adds `just sandbox-wasm`, the `build-site.sh` copy step, the site workflow's devShell and triggers, and the CI wasm32 build. Adds a "Try it" button in the lab hero.

**CSP** (decided in §9): `script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'`, site-wide in `www/_headers`. That file is outside every lane, so this PR waits for Ben's sign-off. Check it on a `just site-deploy` preview, where the headers apply.

---

_Migrated from GitHub issue #250 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

The bindings shipped in #356, the presets in #358, and the page and its worker in #368. The deploy half (site workflow, CI job, CSP, "Try it" button, sitemap) shipped with wf-zrqj, which completes the phase.
