---
# wf-ws10
title: 'fix(ci): every aarch64 static build recompiles its dependencies, because the nix cache holds unsigned paths'
status: todo
type: bug
priority: normal
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-29T01:04:13Z
updated_at: 2026-12-29T01:04:13Z
---

`build-static` on aarch64 spends a median of 198 s on `wayfinder-tap-static`, against 63 s on x86_64. No run of 269 took under 124 s. The cost is about 2 minutes on every PR and every push to `main`.

**Cause.** Eight vendored crate sources (`cargo-package-ahash-0.8.12`, `-rusqlite-0.32.1`, `-hashbrown-0.14.5` and five more) are in the R2 cache without a trusted signature. Nix refuses them (`ignoring substitute for ... as it is not signed by any of the keys`), rebuilds them, and then rebuilds everything that refers to them: `vendor-cargo-deps` and `wayfinder-tap-static-deps`, although the latter is in the cache. All four aarch64 logs read show this, on fast and slow runners. `lint-nix` on `main` meets three more such paths (`sha2-0.11.0`, `digest-0.11.3`, `hermit-abi-0.5.2`).

**Why it never heals.** `.github/actions/nix-cache-push` signs the paths in the local store and then runs `nix copy`, which skips a path the cache already has. Reproduced with a `file://` cache and Nix 2.35.6: after signing locally and copying again, the cached `.narinfo` still has no signature. `nix store sign --store <cache> --key-file <key> <path>` adds it.

**Fix.** Sign the built paths in the cache as well, after the copy. The job rebuilds the eight paths each time, so they are in its list and the first run repairs them. How they first got in unsigned is not known.

Done when an aarch64 `build-static` log has no `ignoring substitute` line and no `wayfinder-tap-static-deps>` line, on a PR that does not change `Cargo.lock`.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.
