---
# wf-250
title: 'feat(www): read-only sandbox page at /sim/sandbox/ (design 42, phase 3)'
status: todo
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-06T21:13:53Z
updated_at: 2026-12-16T04:20:10Z
blocked_by:
    - wf-248
---

Design: [`docs/design/42-browser-simulation-sandbox.md`](https://github.com/benj2468/wayfinder/blob/main/docs/design/42-browser-simulation-sandbox.md) (#238).

Depends on wf-248.

**Scope** (§3.4–§3.6): wasm-bindgen bindings, a Web Worker, and `/sim/sandbox/` with presets (failover grid by default), play/pause/speed/seed, a live view and two live charts. No editing yet. Adds `just sandbox-wasm`, the `build-site.sh` copy step, the site workflow's devShell and triggers, and the CI wasm32 build. Adds a "Try it" button in the lab hero.

**CSP** (decided in §9): `script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'`, site-wide in `www/_headers`. That file is outside every lane, so this PR waits for Ben's sign-off. Check it on a `just site-deploy` preview, where the headers apply.

---

_Migrated from GitHub issue [#250](https://github.com/benj2468/wayfinder/issues/250), opened by benj2468._
