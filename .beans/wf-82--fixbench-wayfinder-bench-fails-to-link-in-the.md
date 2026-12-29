---
# wf-82
title: 'fix(bench): wayfinder-bench fails to link in the clangStdenv devShell (alloca -flto vs ld.bfd)'
status: completed
type: task
priority: low
tags:
    - area::infra
    - effort::S
    - type::test-ci
created_at: 2026-10-01T05:06:57Z
updated_at: 2026-12-28T03:17:35Z
---

`just bench-smoke` (and any `cargo bench -p wayfinder-bench`) fails to link in the default devShell on main:

```
ld.bfd: .../liballoca-*.rlib: error adding symbols: file format not recognized
```

**Cause:** the devShell uses `clangStdenv`, so `CC=clang`. `alloca 0.4.0`'s `build.rs` adds `-flto` exactly when `option_env!("CC") == Some("clang")`, so its C object is LLVM bitcode. The final link goes through `ld.bfd`, which can't read bitcode.

**Workaround:** set `CC` to clang's full path (`CC=$(command -v clang) just bench-smoke`), which no longer matches the exact string.

**Possible fixes:**
- export `CC` as a full path in the devShell;
- link with `lld` (`-C link-arg=-fuse-ld=lld`);
- drop the dependency that pulls in `alloca`.

`bench-smoke` isn't a CI gate, which is why this went unnoticed; worth adding it, since it's the only thing that checks the bench fixtures still converge.

## GitHub discussion

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27. This bug has been open since 2026-10-01 and no agent lane covers it. It is infra (the devShell toolchain and `wayfinder-bench` linking), and `flake.nix` is outside every role. It needs Ben, or an owner assigned.

---

_Migrated from GitHub issue #82 (deleted after the move to beans, 2026-12-15), opened by benj2468._


## Summary of Changes

- #582 had already fixed the link failure, in `flake.nix`'s devShell.
- CI's `test-alloc-gate` job (`.github/workflows/ci.yml`) now runs every
  criterion benchmark once, so a fixture that stops converging fails the run.
