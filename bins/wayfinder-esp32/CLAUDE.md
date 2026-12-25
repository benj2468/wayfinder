# CLAUDE.md — ESP32 firmware

**bins/wayfinder-esp32** — the original ESP32 (Xtensa LX6). Runs the same
`wayfinder_embedded_driver::Driver` the other boards do, on `esp-rtos`'s
embassy executor, at its own capacity profile, over **ESP-NOW** on its own
Wi-Fi radio (design 38). If the radio does not come up the interface is
`MeshLink::Absent`, named `espnow(absent)`, and the node keeps serving the
management API. That API is on UART0 — the part has no USB
peripheral at all, so a dev board's USB socket is an external CP2102/CH340
bridge and `wayfinderctl --serial` is the only way in. **That UART carries
the management API and no console of ours**: one sharing it would
desynchronise the framing, so this board selects no `wayfinder-log` text sink
and its records are read back over the same port with `wayfinderctl logs`.
Two things still write there and neither can be stopped from the application
— the ROM and second-stage bootloaders on every reset, which is why
`connect_serial` drains before its first frame, and `esp-backtrace` rendering
a panic.

Its identity and credential are durable: a seed minted once from the SAR-ADC
TRNG (the bare `Rng` on this part is *pseudo*-random without the RF subsystem)
and kept in a flash partition. **`partitions.csv` is this board's `memory.x`**
— the only statement of where anything lives, since there is no linker script
to carve a store out of. `identity.rs` reads that table back at runtime and
asks for its partition by label rather than repeating an offset, so the two
cannot drift apart. (That code, like the link and the serve loop, lives in
`libs/wayfinder-esp`.)
Xtensa has no usable upstream LLVM backend (stock nightly lists the target
but cannot compile `compiler_builtins` for it), so the Xtensa boards are the
ones whose compiler fenix cannot supply — see the `esp-toolchain` section of
the justfile, `espupWrapped` in `flake.nix` and `nix/esp-toolchain`. Flashed
over its ROM serial bootloader with `espflash` (`just flash-esp32`), not a
debug probe.

Two numbers worth knowing before sizing anything here. `esp-hal` gives the
application `0x3ffb0000..0x3ffe0000` — **192 KB of DRAM**, not the part's
headline 320 KB, the rest being ROM and Bluetooth reservations — and statics
and stack share it, so a `.stack` of ~190 KB in a near-empty image is the
linker handing out the remainder rather than a cost (194,684 bytes, i.e.
~190 KiB — every other DRAM figure here is bytes or KiB, so read it that
way). The image leaves 110,304 bytes of it for stack in `--release`. The
96 KiB heap the management API shares with the Wi-Fi driver is **not** in it:
it fills `dram2`, the DRAM past the ROM's data that `linkall.x` leaves free
once the bootloader is done.

Its stack gate is **`just stack-budget-esp32`**, separate from `just
stack-budget` for the same toolchain reason; CI runs it in `build-xtensa`. It has no `memory.x` to read:
the stack is cpu0's `_stack_end_cpu0.._stack_start_cpu0` from `linkall.x`,
which `esp-rtos` hands its main task. `scripts/stack-budget.py` reads the
Xtensa image with Espressif's GNU objdump: a frame is `entry a1, N` (plus a
`movsp` past 32,760 bytes), and a call is almost always `callx8` through a
register loaded by `l32r`, so the chain follows the literal. The deepest
chain sits at 34% of a 60% limit.
