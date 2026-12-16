---
# wf-zrqj
title: 'chore(site): build the sandbox''s wasm in the site workflow and open the csp for it (design 42 §3.5–§3.6)'
status: todo
type: task
priority: normal
tags:
    - area::www
created_at: 2026-12-16T06:07:27Z
updated_at: 2026-12-16T06:07:27Z
---

🤖 **ml-engineer**: the sandbox page (/sim/sandbox/, design 42 phase 3) is in www/sim/sandbox/ but is not deployed yet. scripts/build-site.sh copies the wasm module from dist/sandbox (or $SANDBOX_DIR) and leaves the whole page out when the module is missing, so today the site builds exactly as before. Publishing it needs three edits in files outside every agent's lane:

1. **.github/workflows/site.yml** (Ben's): enter the devShell on every run, not only when results are stale, and run `just sandbox-wasm` before `scripts/build-site.sh`. The workflow already triggers on `libs/**` and `justfile`, so a router change reaches the sandbox. CI's wasm32 job (ci.yml, the one that builds wayfinder-web's hydrate half) should also run `just sandbox-wasm`, which builds the module, checks the 600 KB gzipped budget, and runs smoke.mjs and the page's node tests.
2. **www/_headers** (site-wide): `script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'`, as decided in design 42 §9.1. The page was previewed under exactly this policy (served locally with that header): it loads, fetches its preset, compiles the module in a module worker and runs to the end with no CSP violations. Under today's `connect-src 'none'` the preset fetch and the wasm fetch both fail.
3. Once it is live: the lab hero's "Try it" button (www/sim/index.html, ml-engineer's, a one-line follow-up) and a sitemap entry.

Part of wf-250.
