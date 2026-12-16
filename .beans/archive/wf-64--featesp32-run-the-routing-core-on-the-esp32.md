---
# wf-64
title: 'feat(esp32): run the routing core on the ESP32'
status: completed
type: feature
priority: normal
tags:
    - 'area::embedded'
    - 'area::routing'
    - 'effort::M'
    - needs-design
created_at: 2026-09-28T04:44:22Z
updated_at: 2026-09-28T04:44:24Z
---

> Imported from GitLab wf-62, opened 2026-09-13, closed 2026-09-15.

`bins/wayfinder-esp32` currently boots, prints a banner and heartbeats (MR GitLab !193).
It links no routing at all. This is the step that makes it a node: hand
`wayfinder_embedded_driver::Driver` a `Clock` and let the same `CentralRouter`
the nRF and STM32 boards run execute on Xtensa.

## Seams to fill

- **`Clock`** (`wayfinder_embedded_driver::Clock`) over `esp_hal::time::Instant`
  — monotonic milliseconds since boot, the same contract `libs/wayfinder-nrf`'s
  `clock.rs` implements.
- **An executor.** `Driver::run` is an `async fn` with no executor of its own.
  esp-hal 1.1 pairs with `esp-rtos` 0.3 for embassy-compatible tasks and a time
  driver; whether this board takes that or a bare `block_on` around the one
  driver future is the open decision — the nRF uses `embassy-executor`, and the
  driver races link `recv` against the OGM timer with `embassy_futures::select`
  either way.
- **An allocator.** `tracing-core` does an unconditional `extern crate alloc`,
  so every board carrying the log plumbing needs one: `esp-alloc` here, sized
  the way `wayfinder-stm32f411`'s `HEAP_SIZE_BYTES` is.
- **A capacity profile** via `wayfinder::define_profile!`. `Driver::new` builds
  at host capacities (128 originators, 8 interfaces, 2048-byte frames), which
  is a Linux gateway's sizing — the STM32F411 blew its RAM budget outright that
  way, and it is the first thing to get right rather than discover at link time.

## Risk worth measuring first

The hello-world image already reports **194 KB of `.bss`** against this part's
320 KB of DRAM, before any router state exists. That is presumably
`xtensa-lx-rt`'s stack region plus esp-hal statics, but it should be measured
(`esp-env xtensa-esp-elf-nm --size-sort -S`) before a profile is chosen, not
after the link fails. Note also that ESP-NOW (wf-65) brings the Wi-Fi stack and
its own tens of KB, so the two tickets share one RAM budget.

## Done when

`just build-esp32` links a router-carrying image, it boots on hardware, and its
`trace!`/`info!` records show the engine running (needs wf-68 for a text sink, or
read them over the management API once wf-66 lands).

---

_Migrated from GitHub issue [#64](https://github.com/benj2468/wayfinder/issues/64), opened by benj2468._
