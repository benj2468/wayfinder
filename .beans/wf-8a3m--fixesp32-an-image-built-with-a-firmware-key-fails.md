---
# wf-8a3m
title: 'fix(esp32): an image built with a firmware key fails the stack gate on main (64% of 60%)'
status: completed
type: bug
priority: normal
tags:
    - area::embedded
created_at: 2026-12-17T05:56:10Z
updated_at: 2026-12-22T03:00:00Z
---

🤖 **firmware-engineer**: found while measuring the probation fatal-reset change.

`just stack-budget-esp32` builds without `WAYFINDER_FIRMWARE_KEY`, so it gates an image whose update path is compiled out (deepest chain 36,384 B, 34%). The image that takes updates is built with the key, and that one fails the gate on main at 1253ae09:

- deepest direct-call chain 66,864 B, **64%** of cpu0's stack, against the 60% limit;
- the chain is the embedded driver's mgmt arm -> `wayfinder_protos::service::handle_router` (22,240 B frame) -> `wayfinder_auth::key::verify_signature` (5,376 B) -> `Scalar::from_hash` -> a curve25519-dalek `Scalar29` function whose frame the gate reads as 32,480 B;
- on the probation-reset branch the same chain reads 58,928 B (57%), the only difference being that dalek frame (24,384 B), which that change does not touch: LTO inlining moves it.

Measured with a dummy key (`ab` x 32), `--release`, Espressif's rustc fork from `just esp-toolchain`.

To do: confirm the dalek frame is real (a 24-32 KB frame for 29-bit-limb scalar arithmetic is suspicious, so it may be the gate's `movsp` handling), then either shrink the chain (`handle_router`'s 22 KB frame is the other big term) or have the recipe build with a key so it gates the image that is flashed.

## Summary of Changes

The dalek frame was not real. It was the literal pool after a 24-byte function, which objdump decodes as code and lists under that function; some of curve25519's constants read as `entry a1, N`. `scripts/stack-budget.py` now ends each Xtensa function at its symbol's size. The keyed image's real chain is 36,752 B, 35% of cpu0's stack. `just stack-budget-esp32` now builds with a key, so it checks the image that takes updates.
