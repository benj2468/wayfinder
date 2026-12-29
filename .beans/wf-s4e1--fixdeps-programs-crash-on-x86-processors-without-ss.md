---
# wf-s4e1
title: 'fix(deps): programs crash on x86 processors without sse4.1'
status: completed
type: bug
priority: normal
tags:
    - area::auth
    - effort::S
created_at: 2026-12-27T06:10:00Z
updated_at: 2026-12-27T06:10:00Z
---

🤖 Found while answering the review of design 70 (PR #601). `chacha20` 0.10.1, which `rand` uses for random numbers, runs an SSE4.1 instruction without checking for it. `wayfinderctl cert keygen` dies with an illegal instruction on such a processor. Virtual machines often show one, and QEMU's default is.

## Summary of Changes

`Cargo.lock` moves `chacha20` to 0.10.2, which fixes it ([RustCrypto #580](https://github.com/RustCrypto/stream-ciphers/pull/580)).
