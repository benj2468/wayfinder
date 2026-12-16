---
# wf-257
title: 'chore(nrf52840): build and lint the dk''s bootloader in just and ci'
status: completed
type: task
created_at: 2026-12-08T00:54:39Z
updated_at: 2026-12-12T05:14:50Z
---

🤖 **firmware-engineer**: #256 adds `bins/wayfinder-nrf52840-boot`, the DK's embassy-boot bootloader, as its own `[workspace]`. Once it merges, nothing builds it, so a break shows up only when someone builds it by hand. Root `CLAUDE.md` describes where that leaves a board (the ESP32). Crew's tool policy refused my edits to `justfile` and `CLAUDE.md` (`Edit justfile`: "Editing justfile is not allowed: it is outside the firmware lane"), and `.github/` is Ben's, so these changes are filed here instead of carried in the PR.

**`justfile`** (the patch I tried to apply):

```just
build-embedded: build-nrf52840 build-nrf52840-boot build-nrf52840-dongle ...
clippy-embedded: clippy-nrf52840 clippy-nrf52840-boot clippy-nrf52840-dongle ...

[doc("Build the nRF52840-DK's embassy-boot bootloader.")]
build-nrf52840-boot:
    cd bins/wayfinder-nrf52840-boot && cargo build --locked

[doc("Lint the nRF52840-DK's embassy-boot bootloader.")]
clippy-nrf52840-boot:
    cd bins/wayfinder-nrf52840-boot && cargo clippy --locked -- -D warnings
```

Also add `cd bins/wayfinder-nrf52840-boot && cargo clean` to `clean-embedded`.

**CI:** the `build-embedded` job should run `just build-nrf52840-boot clippy-nrf52840-boot`, or whatever the job calls when the umbrella recipes change. The crate's `build.rs` also runs the A/B layout check, so building it is the layout gate for `dk-layout.x` as well.

**Root `CLAUDE.md`:** add the crate under "Crates outside the root workspace" and "Bare-metal boards". Suggested text:

> **bins/wayfinder-nrf52840-boot** is the DK's `embassy-boot` bootloader (design 31 §3.1), in its own `[workspace]`. It is not flashed on any board until the DK's `memory.x` moves onto the A/B layout. Its `embassy_nrf::init` must agree with the application's on `embassy-nrf`'s UICR-affecting features and LFCLK source, or the handoff breaks silently.

Check locally: `cd bins/wayfinder-nrf52840-boot && cargo build --locked && cargo clippy --locked -- -D warnings` is green at #256's head.

---

_Migrated from GitHub issue [#257](https://github.com/benj2468/wayfinder/issues/257), opened by app/crew-benj2468._
