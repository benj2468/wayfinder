---
# wf-n7si
title: 'fix(footprint): name generic functions and impls in the footprint report'
status: completed
type: bug
priority: normal
tags:
    - area::infra
    - type::footprint
created_at: 2026-12-28T02:58:53Z
updated_at: 2026-12-28T02:58:53Z
---

Rust 1.100 (#556) mangles every symbol as v0, and `scripts/footprint.py` read only v0's plain paths. In the WL55's image 920 of 1,159 names stayed mangled, 21 of the 25 in its report among them. A mangled name holds a hash of its crate's version and compiler, so after a bump `footprint-diff` shows one function as gone and another as new.

Reported by the footprint-engineer in its log (2026-12-24).

## Summary of Changes

`demangle` in `scripts/footprint.py` now reads all of v0 that the board images use: generics, impls, traits, back-references and constants, without the crates' hashes. `measure` calls it for every symbol, so CI's `footprint` artifact, the job summary on a PR and `just footprint-diff` all get the readable names.

All 4,555 v0 names in the WL55, ESP32-C6 and DK images decode, and each matches binutils' `c++filt` once its hashes, type suffixes and closure numbers are removed. No size changes.
