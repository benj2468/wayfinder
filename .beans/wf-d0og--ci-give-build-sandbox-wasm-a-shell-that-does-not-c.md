---
# wf-d0og
title: 'ci: give build-sandbox-wasm a shell that does not compile wayfinder-py'
status: todo
type: task
priority: low
tags:
    - agent::infra
created_at: 2026-12-31T19:49:01Z
updated_at: 2026-12-31T19:49:01Z
---

Split from wf-km4h. When build-sandbox-wasm does build, it enters the default devShell, whose shell hook compiles wayfinder-py (about 80 s) and installs the Python packages. `just sandbox-wasm` uses only cargo with the wasm target, wasm-bindgen, wasm-opt (binaryen), gzip and just. A devShell with only those, like `devShells.pytest`, would save that time on the ~57% of runs that build. Check first that nothing else in the recipe reads the Python environment, and measure the before and after from real runs.
