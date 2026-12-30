---
# wf-ws10
title: 'fix(ci): every aarch64 static build recompiles its dependencies, because the nix cache holds unsigned paths'
status: completed
type: bug
priority: normal
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-29T01:04:13Z
updated_at: 2026-12-30T09:14:09Z
---

`build-static` on aarch64 spends a median of 198 s on `wayfinder-tap-static`, against 63 s on x86_64. No run of 269 took under 124 s. The cost is about 2 minutes on every PR and every push to `main`.

**Cause.** Eight vendored crate sources (`cargo-package-ahash-0.8.12`, `-rusqlite-0.32.1`, `-hashbrown-0.14.5` and five more) are in the R2 cache without a trusted signature. Nix refuses them (`ignoring substitute for ... as it is not signed by any of the keys`), rebuilds them, and then rebuilds everything that refers to them: `vendor-cargo-deps` and `wayfinder-tap-static-deps`, although the latter is in the cache. All four aarch64 logs read show this, on fast and slow runners. `lint-nix` on `main` meets three more such paths (`sha2-0.11.0`, `digest-0.11.3`, `hermit-abi-0.5.2`).

**Why it never heals.** `.github/actions/nix-cache-push` signs the paths in the local store and then runs `nix copy`, which skips a path the cache already has. Reproduced with a `file://` cache and Nix 2.35.6: after signing locally and copying again, the cached `.narinfo` still has no signature. `nix store sign --store <cache> --key-file <key> <path>` adds it.

**Fix.** Sign the built paths in the cache as well, after the copy. The job rebuilds the eight paths each time, so they are in its list and the first run repairs them. How they first got in unsigned is not known.

Done when an aarch64 `build-static` log has no `ignoring substitute` line and no `wayfinder-tap-static-deps>` line, on a PR that does not change `Cargo.lock`.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.

## Summary of Changes

Fixed by #644: `scripts/nix-cache-push.sh`, which the jobs run through `.github/actions/nix-cache-push/action.yml`, adds our signature with `nix store copy-sigs` to paths the cache already holds unsigned.

Confirmed on 2026-12-30 from CI's own logs:

- **The control shows the fault.** In two aarch64 `build-static` logs from before #644 (runs 52448869113 and 52452301007) Nix refuses the eight crates, 24 `ignoring substitute` lines each, and rebuilds `wayfinder-tap-static-deps`. #644's own first run (52453845727) does the same; the next log read is clean, so its push is what repaired them.
- **No later log does.** Ten runs from 52477243761 on have no `ignoring substitute` line for those crates in any job read (`build-static`, `lint-nix`, `build-nixos-tests`, `build-xtensa`, `image`, `deploy`). Nine of the ten did not rebuild `wayfinder-tap-static-deps`. The tenth (52682195807, #658) rebuilt it on both architectures for another reason, filed as wf-ldt9.
- **`lint-nix` on `main` is clean too**, in all five pushes read. The three paths it used to meet (`sha2-0.11.0`, `digest-0.11.3`, `hermit-abi-0.5.2`) were refused in 52477243761's `build-xtensa` jobs and in no later log read.
- **Time:** the median aarch64 `build-static` job went from 247 s (32 passing runs from 2026-12-28 to #644) to 104 s (53 passing runs since).

How the paths first got in unsigned is still not known. If it happens again, the next job that rebuilds the path signs it.
