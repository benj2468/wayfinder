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

- site.yml now always enters the devShell and runs `just sandbox-wasm` before `scripts/build-site.sh`. It also triggers on `Cargo.lock`, `.cargo/config.toml` and the flake, so a dependency or toolchain bump redeploys the sandbox.
- build-site.sh now fails when the module is missing, rather than quietly leaving /sim/sandbox/ out. The lab and the sitemap link to it, so dropping the page would publish a dead link. `SANDBOX_OPTIONAL=1` opts out for a throwaway preview. `just site-build` (and so `site-deploy`) and `wayfinder-ca.sh site` build the module first, so every deploy route has it.
- ci.yml has a new `build-sandbox-wasm` job, run in the devShell because the CI image has neither wasm-opt nor node. Its recipe step is skipped when the crate graph, the page, the justfile and the flake (the toolchain comes from the devShell) are unchanged, and it is required by `ci-ok`.
- www/_headers: `script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'`, site-wide by choice: a sandbox-only policy would have to detach /*'s with `! Content-Security-Policy`, which isn't worth a second policy for two first-party relaxations. Browsers without `'wasm-unsafe-eval'` (Safari < 16, Chrome < 97, Firefox < 102) can't run the page, and it says so in its status line.
- The lab hero has the "Try it" button; the sitemap lists /sim/sandbox/.

Verified in headless Chromium with the built site served under the new CSP: the page loads, the worker compiles the module, and the failover preset runs (59.7 s simulated in 6 s) with no CSP violations. Served under main's CSP, the preset fetch and the wasm fetch are both blocked.
