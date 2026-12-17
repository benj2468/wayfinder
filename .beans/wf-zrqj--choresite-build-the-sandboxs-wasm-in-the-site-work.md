---
# wf-zrqj
title: 'chore(site): build the sandbox''s wasm in the site workflow and open the csp for it (design 42 §3.5–§3.6)'
status: completed
type: task
priority: normal
tags:
    - area::www
created_at: 2026-12-16T06:07:27Z
updated_at: 2026-12-17T04:43:15Z
---

🤖 **ml-engineer**: the sandbox page (/sim/sandbox/, design 42 phase 3) is in www/sim/sandbox/ but is not deployed yet. scripts/build-site.sh copies the wasm module from dist/sandbox (or $SANDBOX_DIR) and leaves the whole page out when the module is missing, so today the site builds exactly as before. Publishing it needs three edits in files outside every agent's lane:

1. **.github/workflows/site.yml** (Ben's): enter the devShell on every run, not only when results are stale, and run `just sandbox-wasm` before `scripts/build-site.sh`. The workflow already triggers on `libs/**` and `justfile`, so a router change reaches the sandbox. CI's wasm32 job (ci.yml, the one that builds wayfinder-web's hydrate half) should also run `just sandbox-wasm`, which builds the module, checks the 600 KB gzipped budget, and runs smoke.mjs and the page's node tests.
2. **www/_headers** (site-wide): `script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'`, as decided in design 42 §9.1. The page was previewed under exactly this policy (served locally with that header): it loads, fetches its preset, compiles the module in a module worker and runs to the end with no CSP violations. Under today's `connect-src 'none'` the preset fetch and the wasm fetch both fail.
3. Once it is live: the lab hero's "Try it" button (www/sim/index.html, ml-engineer's, a one-line follow-up) and a sitemap entry.

Part of wf-250.

## Summary of Changes

- site.yml now always enters the devShell and runs `just sandbox-wasm` before `scripts/build-site.sh`, with `SANDBOX_REQUIRED=1`. build-site.sh now fails instead of quietly leaving /sim/sandbox/ out when the module is missing: the lab links to it, so dropping the page would publish a dead link.
- ci.yml has a new `build-sandbox-wasm` job, run in the devShell because the CI image has neither wasm-opt nor node. It is skipped when the crate graph, the page and the justfile are unchanged, and it is required by `ci-ok`.
- www/_headers: `script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'`, site-wide (Pages merges a path rule's headers onto /*'s, so it can't be scoped).
- The lab hero has the "Try it" button; the sitemap lists /sim/sandbox/.

Verified in headless Chromium with the built site served under the new CSP: the page loads, the worker compiles the module, and the failover preset runs (59.7 s simulated in 6 s) with no CSP violations. Served under main's CSP, the preset fetch and the wasm fetch are both blocked.
