---
# wf-apir
title: 'fix(stack-budget): print readable function names'
status: todo
type: bug
priority: low
tags:
    - agent::firmware
    - effort::S
created_at: 2026-12-28T02:58:53Z
updated_at: 2026-12-31T13:53:59Z
---

Since Rust 1.100 (#556), `scripts/stack-budget.py` lists frames and call chains by mangled v0 name, cut to the column's width, so two long names can look the same. `scripts/footprint.py`'s `demangle` reads them all. The script is the firmware-engineer's.
