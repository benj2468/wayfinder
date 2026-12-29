---
# wf-pbkg
title: 'fix(firmware): the stack gate checks a 1.96.1 image but every flashed image is built on nightly'
status: completed
type: bug
priority: normal
tags:
    - type::footprint
    - area::firmware
created_at: 2026-12-16T12:17:19Z
updated_at: 2026-12-25T20:07:04Z
---

🤖 **footprint-engineer**: a follow-up to wf-178.

## What

wf-178 put `just stack-budget-*` on CI's Rust 1.96.1 (`_ci-rust` in the `justfile`), so that a local pass means the same as CI's. It did not touch the images that ship. Every image that is flashed is still built on the devShell's fenix nightly: `just build-*` and `just flash-nrf52840` run the shell's `cargo`, and `nix/firmware.nix` (whose comment says "the firmware is developed and flashed by hand on nightly") builds the HIL archive's `firmware-*` the same way. So the stack gate reads an ELF that no board ever runs.

The two compilers produce measurably different WL55 relay images at a4de2b99 (`--release`):

| | CI 1.96.1 (gated) | nightly 1.99.0 2026-08-13 (flashed) |
|---|---|---|
| deepest chain under a task poll | 18,932 B (53% of 35,512) | 15,452 B (43% of 36,080) |
| `Driver::run_once` frame | 9,856 B | 6,448 B |
| radio task future (`radio_task::POOL`) | 1,680 B | 1,104 B |
| statics (`.data + .bss`) | 30,024 B | 29,452 B |
| flash (38-character build path) | 213,956 B | 214,176 to 214,360 B (±200 B between checkouts) |

Today the gate is the stricter of the two for stack, so it errs on the safe side. Nothing keeps it that way. The difference comes from which copies each compiler elides, and wf-178 recorded the same pair at 49% (nightly) against 67% (1.96). Flash differs by only 220 to 404 bytes on this tree, depending on the checkout (nightly bigger), so the stack half is what carries this bean; a flash budget gate (roadmap P.6) built like `stack-budget` would still read the wrong compiler's image. (Flash must be compared at one build path: the image embeds the checkout's absolute path about 220 times, see wf-v848.)

## Measured how

```bash
just stack-budget-wl55jc        # CI 1.96.1; copy the ELF aside afterwards
(cd bins/wayfinder-wl55jc && CARGO_TARGET_DIR=$PWD/../../target/fp-fresh cargo build --release --locked)   # devShell nightly
python3 scripts/stack-budget.py target/fp-fresh/thumbv7em-none-eabi/release/wayfinder-wl55jc \
  --memory-x bins/wayfinder-wl55jc/memory.x --chip stm32wl55jc --task-poll-pct 12
readelf -SW <elf>; nm -S --size-sort <elf>
```

Full numbers: the WL55JC rows of `docs/footprint/ledger.md` on PR #377's branch (closed unmerged; that ledger was replaced by CI's `footprint` artifact in #386). The other Cortex-M boards were not measured in this run. The same split applies to them by construction.

## The lever

Make the gate and the flashed image the same compiler. Either:

1. **Build the firmware on the pinned 1.96.1** (`nix/firmware.nix`'s `toolchain`, and the `build-*`/`flash-nrf52840` recipes through `_ci-rust`). This is my recommendation: the gate, CI and the shipped image then agree, and a stable pin moves only when someone bumps it on purpose.
2. **Gate on nightly**: run `stack-budget` on the toolchain `nix/firmware.nix` uses, with CI building it the same way. This undoes wf-178's point that CI's runner image is the reference.

There is no byte saving. The gain is that the gate's number is the shipped image's number.

## The trade-off

- Option 1: firmware loses any nightly-only feature. None was found: the Cortex-M boards build with `cargo build --release --locked` on 1.96.1 today, because that is what the gate does. On this tree it costs the WL55 3,480 B of deepest-chain stack headroom and 572 B of statics (576 B of it the radio task's future), and saves it 220 to 404 B of flash. A second toolchain also lands in the HIL archive's closure.
- Option 2: CI must build the firmware on a nightly pinned through `flake.lock`, and a fenix bump moves the gate without any code change.
- The Xtensa boards are out of scope here: they build only on Espressif's fork, which is a single toolchain already.

## Suggested owner

Ben: `justfile`, `flake.nix`, `nix/firmware.nix` and CI are his. Alternatively the firmware-engineer, if a bean hands them those files.

## Progress

The move to Rust 1.100.1 did the Nix half of option 1: `nix/firmware.nix` builds the images on the stable release in `nix/rust-manifest.nix`, the same one CI's gates and `_ci-rust` use. Still on the devShell's nightly: the `just build-*` recipes and `just flash-nrf52840`, for a board flashed by hand.

## Summary of Changes

The other half of option 1. Every recipe that builds a Cortex-M or ESP32-C6 image to flash now goes through `_ci-rust`, so it uses the compiler the stack gate checks: `flash-nrf52840`, `flash-esp32c6`, `hil-fresh`, `build-nrf52840-release`, `build-nrf52840-dongle-release`, `build-stm32f411` and `build-wl55jc` in the `justfile`. New recipes cover the boards that had only a bare `cargo run --release`: `flash-nrf52840-app`, `flash-nrf52840-dongle`, `flash-stm32f411` and `flash-wl55jc`, and the docs name them.

A bare `cargo run --release` in a board's directory still builds on the nightly; the docs say so. The debug `build-*` and the `clippy-*` recipes stay on the nightly, since nothing they produce is flashed. The Xtensa boards have one toolchain already.
