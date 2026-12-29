---
# wf-nd91
title: 'fix(bench): the criterion benches do not link in the devshell'
status: completed
type: bug
priority: low
tags:
    - type::test-ci
created_at: 2026-12-24T19:06:46Z
updated_at: 2026-12-25T20:07:04Z
---

🤖 **routing-engineer**: `cargo bench -p wayfinder-bench --bench packet_path` fails on the agents' aarch64 box, on `main` at b41b0e57 as well: `ld.bfd: liballoca-….rlib: error adding symbols: file format not recognized`. A fresh target directory does not help, and `CFLAGS=-fno-lto` does, so criterion's C dependency `alloca` is probably compiled to LTO bitcode that `ld.bfd` cannot read. `just bench-alloc` uses divan and still links. Not checked on x86_64 or in CI.

## Summary of Changes

The devShell's stdenv sets `CC=clang`, and criterion's `alloca` 0.4.0 compiles its C with `-flto` when it is built with exactly that (its `build.rs`). The archive then holds LLVM bitcode, which the shell's GNU `ld` cannot read. The devShell now exports `CFLAGS=-fno-lto` (`flake.nix`'s `shellHook`), which `cc` applies last, so `just bench*` links.

Reproduced on x86_64 as well, with nixpkgs' clang 21 and `CC=clang`: the same error, and with the flag the bench links. The devShell itself was not entered, because the cloud machine cannot download all of it.
