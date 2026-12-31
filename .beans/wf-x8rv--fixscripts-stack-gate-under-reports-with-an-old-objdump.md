---
# wf-x8rv
title: 'fix(scripts): fail the RISC-V stack gate when objdump misnames calls'
status: todo
type: bug
priority: low
tags:
    - area::infra
created_at: 2026-12-27T09:43:53Z
updated_at: 2026-12-27T09:43:53Z
---

Found while measuring the ESP32-C6 for wf-65. CI is not affected: its toolchain has `llvm-tools`.

Without that component, `scripts/stack-budget.py`'s `find_tool` falls back to the system's `llvm-objdump`. LLVM 18's resolves a backward `auipc ra` + `jalr` on RV32 to a wrong name with a huge offset, for example `<_rtc_fast_persistent_start+0xf208aa28>` for a call to `run_once_with_mgmt`. `scan_riscv` counts that as a named target, then skips it as a label inside a function. So `riscv_listing_errors` sees nothing wrong and the gate passes on a chain that is too short: 14,560 bytes, where the toolchain's own `llvm-objdump` reads 29,296 on the same image.

- [ ] a failing test: a listing whose `jalr off(ra)` targets are `<symbol+0xf…>` must be an error
- [ ] count an offset target on a `jalr off(ra)` call as unnamed, so the existing check refuses the listing
