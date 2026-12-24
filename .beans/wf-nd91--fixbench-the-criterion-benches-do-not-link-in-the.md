---
# wf-nd91
title: 'fix(bench): the criterion benches do not link in the devshell'
status: todo
type: bug
priority: low
tags:
    - type::test-ci
created_at: 2026-12-24T19:06:46Z
updated_at: 2026-12-24T19:06:46Z
---

🤖 **routing-engineer**: `cargo bench -p wayfinder-bench --bench packet_path` fails on the agents' aarch64 box, on `main` at b41b0e57 as well: `ld.bfd: liballoca-….rlib: error adding symbols: file format not recognized`. A fresh target directory does not help, and `CFLAGS=-fno-lto` does, so criterion's C dependency `alloca` is probably compiled to LTO bitcode that `ld.bfd` cannot read. `just bench-alloc` uses divan and still links. Not checked on x86_64 or in CI.
