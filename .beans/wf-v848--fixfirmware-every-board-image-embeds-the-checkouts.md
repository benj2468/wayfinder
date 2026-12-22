---
# wf-v848
title: 'fix(firmware): every board image embeds the checkout''s absolute path about 220 times'
status: completed
type: bug
priority: normal
tags:
    - type::footprint
    - area::firmware
created_at: 2026-12-16T12:26:53Z
updated_at: 2026-12-22T02:40:00Z
---

🤖 **footprint-engineer**: found while baselining the WL55 relay (PR #377).

## What

`tracing` names every callsite `event <absolute source path>:<line>`, and those names land in `.rodata`. The WL55JC relay image at a4de2b99 (`--release`, devShell nightly 1.99.0 2026-08-13) holds **220 copies of the checkout's absolute path**. Built in a checkout whose path is 38 characters long, **8,032 bytes of its 214,360 bytes of flash are that path** (`.rodata` 56,124 B against 48,092 B with the path remapped to `.`). That is about 18% of the 43,688 bytes the board has left.

The second cost is that flash size depends on where the tree was built: CI's checkout, the Nix sandbox (`/build/…`) and each developer's clone each give a different number from the same commit, about 220 bytes per character of path. The flash budget gate #386 added (`scripts/footprint-budget.toml`) passes or fails on the runner's directory name, which is why it says to compare CI's numbers only with CI's. It already made two measurements of the same commit disagree by 2.8 KB in PR #377's first round. Remapping alone will not make nightly flash independent of the build directory to the byte, though: two 38-character checkouts of a4de2b99 gave nightly `.text` 184 bytes apart, in the plain and the remapped build alike (cause not traced; see `docs/footprint/ledger.md` on PR #377's branch, closed unmerged), so the gate's threshold needs about ±200 bytes of slack on top of the remap.

The other Cortex-M boards were not measured; every board that links `tracing` callsites has the same cost by construction, scaled by its callsite count.

## Measured how

From the repository root, at a4de2b99:

```bash
R=$PWD
(cd bins/wayfinder-wl55jc && CARGO_TARGET_DIR=$R/target/fp-fresh cargo build --release --locked)
strings target/fp-fresh/thumbv7em-none-eabi/release/wayfinder-wl55jc | grep -c "$R"     # 220
(cd bins/wayfinder-wl55jc && CARGO_TARGET_DIR=$R/target/fp-remap \
  RUSTFLAGS="-C link-arg=-Tlink.x -C link-arg=-Tdefmt.x --remap-path-prefix=$R=." \
  cargo build --release --locked)
readelf -SW target/fp-{fresh,remap}/thumbv7em-none-eabi/release/wayfinder-wl55jc   # .rodata 56,124 vs 48,092
```

`RUSTFLAGS` replaces the board's `rustflags` in `.cargo/config.toml`, hence the repeated `-T` arguments. Dependencies from crates.io contributed no path strings to this image; all 220 are workspace paths.

## The lever

Strip the checkout prefix at build time for every firmware build: `--remap-path-prefix=<checkout>=.` wherever the image is built (`just build-*`, `just stack-budget-*`, `nix/firmware.nix`, CI's `build-embedded`). A path is not known statically, so it cannot be written into `.cargo/config.toml` as a constant; it has to be passed by whatever starts the build (or by cargo's `trim-paths` profile option, which was unstable when I last knew; I did not check the pinned 1.96.1). Saving: 8,032 B on the WL55 at a 38-character path, measured; 220 B per character in general, and the build size stops depending on the directory.

## The trade-off

- Log lines read `./libs/batman/src/engine.rs:2578` instead of the absolute path. Nothing on the board resolves that path, so this looks free.
- If the same flag reaches debug info, a debugger (probe-rs, gdb) needs a source-path mapping to find the sources. Debug info is not flashed, so this costs no bytes either way, but it is a step for whoever debugs on a probe. Scoping the remap to non-debuginfo paths needs `-Zremap-path-scope` (nightly).
- It is one more flag every build entry point must agree on; a build that misses it is ~8 KB bigger, not broken.

## Suggested owner

Ben: the `justfile`, `nix/firmware.nix` and CI carry the build entry points. Or the firmware-engineer, if a bean hands them those files.

## Summary of Changes

The `justfile`, CI's `build-stack-budget` job and `nix/firmware.nix` pass `--remap-path-prefix=<checkout>=.` through `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`, which Cargo joins with each board's own `[target.*]` flags. The two Xtensa boards kept theirs under `[build]`, where Cargo would have ignored them, so those moved. `scripts/footprint.py measure` now fails on an image that names the checkout. The STM32F411 image went from 190 such paths to none and lost 2,392 B of flash at a 13-character path.
