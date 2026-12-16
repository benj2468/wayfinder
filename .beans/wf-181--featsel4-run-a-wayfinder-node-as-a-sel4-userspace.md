---
# wf-181
title: 'feat(sel4): run a wayfinder node as a seL4 userspace component'
status: draft
type: feature
priority: normal
tags:
    - 'area::embedded'
    - 'effort::L'
    - needs-design
created_at: 2026-11-29T18:09:25Z
updated_at: 2026-11-29T18:09:25Z
---

seL4 now has first-party Rust support for userspace ([docs](https://docs.sel4.systems/projects/rust/), [`seL4/rust-sel4`](https://github.com/seL4/rust-sel4)). The routing core is already `#![no_std]` and heap-free, and `wayfinder-embedded-driver` is HAL-agnostic, so a wayfinder node should run as a seL4 userspace component the same way it runs on the nRF, STM32 and ESP32 boards.

**Why bother:** seL4 is a formally verified microkernel. It would let us split a node into isolated protection domains: the router, the identity and keys, and the management API. A bug in the frame parser could then not reach the seed. No other target we have can say that.

## What upstream gives us (read 2026-11-29)

- **Crates:** `sel4` (API bindings), `sel4-root-task` (a root-task runtime), `sel4-microkit` (Microkit protection-domain runtime and IPC). They aren't on crates.io, so use git deps. They're tested against seL4 17.0.0 and Microkit ≥ 2.4.0.
- **Async:** `crates/experimental/sel4-async*` is experimental. Upstream has no embassy integration.
- **Targets:** custom rustc JSON specs (`aarch64-sel4*.json`, plus riscv64/riscv32/armv7a/x86_64 variants). They need nightly features (`RUSTC_BOOTSTRAP=1` on stable). The build points at a prebuilt kernel or SDK through `SEL4_PREFIX` / `SEL4_INCLUDE_DIRS` / `SEL4_PLATFORM_INFO` / `SEL4_KERNEL`.
- **Simulation:** Microkit supports `qemu_virt_aarch64` and `qemu_virt_riscv64`. Upstream's own flow is Nix-based (`default.nix`, `hacking/`).
- **Drivers:** `rust-sel4` has a `crates/drivers/` directory, and there's a [Microkit HTTP-server demo](https://github.com/seL4/rust-microkit-http-server-demo) with networking. We haven't checked what either offers for virtio-net or a UART.

## Ask: design doc first

This is a new kind of target: an MMU, a capability OS, no flash, and no vendor HAL. So the first deliverable is `docs/design/NN-sel4-node.md` with `Status: Proposed`, not code. It should settle:

1. **Model:** Microkit protection domains or a root task. (I expect Microkit on `qemu_virt_aarch64`.) Also decide whether v1 is one PD, or splits router / keys / mgmt across PDs from the start.
2. **Executor and `Clock`:** whether to use `sel4-async`, or embassy-executor with an arch and time driver over seL4 notifications and a timer PD.
3. **Mesh medium:** v1 could use `MeshLink::Absent`, the way the ESP32 does today. The real medium is probably a `LinkT` over virtio-net in QEMU.
4. **Management API:** over a UART (the embedded `serve` loop plus `wayfinderctl --serial`), or over a network.
5. **Logging:** a `wayfinder-log` text sink, either seL4 debug putchar or a UART. Check whether `bare.rs`'s `target_os = "none"` gate even matches these target specs.
6. **Durable state:** there's no flash. Decide between a RAM-only `DurableStore` for v1 and virtio-blk.
7. **Toolchain:** how the seL4 kernel and Microkit SDK get into the devShell, and whether QEMU runs can serve as the agent's evidence. A QEMU run isn't hardware, so this target could have a real run-in-CI test, unlike every other board.

## Staging (after the design is accepted)

1. Build a hello-world PD for `bins/wayfinder-sel4` that runs in QEMU.
2. Run `wayfinder_embedded_driver::Driver` with absent links: timers paced, tables ageing, logs readable.
3. Add the management API.
4. Add a mesh link.
5. Then, maybe, the PD split.

## Lane notes for Ben

- `bins/wayfinder-sel4` isn't in the firmware lane's glob in `.crew/crew.yaml`. Widen the glob before code lands.
- `flake.nix` (the seL4 SDK, QEMU), the `justfile`, CI and `wayfinder-log` (a new sink) are out of the lane. Expect those parts to wait on Ben.

---

_Migrated from GitHub issue [#181](https://github.com/benj2468/wayfinder/issues/181), opened by benj2468._
