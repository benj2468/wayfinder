---
# wf-d0og
title: 'ci: give build-sandbox-wasm a shell that does not compile wayfinder-py'
status: completed
type: task
priority: low
tags:
    - agent::infra
created_at: 2026-12-31T19:49:01Z
updated_at: 2027-01-01T13:38:57Z
---

Split from wf-km4h. When build-sandbox-wasm does build, it enters the default devShell, whose shell hook compiles wayfinder-py (about 80 s) and installs the Python packages. `just sandbox-wasm` uses only cargo with the wasm target, wasm-bindgen, wasm-opt (binaryen), gzip and just. A devShell with only those, like `devShells.pytest`, would save that time on the ~57% of runs that build. Check first that nothing else in the recipe reads the Python environment, and measure the before and after from real runs.

## Summary of Changes

`devShells.sandbox-wasm` in `flake.nix` holds only what `just sandbox-wasm`
runs (the Rust toolchain, `wasm-bindgen-cli_0_2_126`, `binaryen`, `nodejs_22`,
`just`) and has no shell hook. Both callers enter it: CI's
`build-sandbox-wasm` (`.github/workflows/ci.yml`, the `ci-cached.sh sandbox`
step) and the site deploy (`.github/workflows/site.yml`, "Build the sandbox's
wasm module"). `scripts/tests/test_ci_workflow.py` fails if any workflow
builds the sandbox in a shell with a hook or `pytestEnv`.

Before, from main's run 53091170408: the step took 191 s, of which about
43 s fetched the default shell and 113 s was its hook (`pip`, `uv sync`
compiling `wayfinder-py`). The recipe reads nothing the hook installs: it
built the same 256 KiB module and passed 82/82 tests in the new shell with
the host environment stripped (`nix develop --ignore-environment`).
