# CLAUDE.md — ESP32-C6 firmware

**bins/wayfinder-esp32c6** — the ESP32-C6: the S3's node (management API on
the on-die USB-Serial-JTAG, ring-only logs, the same profile and
`partitions.csv`) on a **RISC-V** core, the one Espressif part on an
**upstream target** (`riscv32imac-unknown-none-elf`, from fenix), so it is
built, linted and stack-gated in CI like a Cortex-M board, and its workspace
owns `libs/wayfinder-esp`. **Do not copy it to a C3 and expect it to link**:
the `A` in `imac` is what supplies the atomic CAS `tracing-core` needs, and
the C3 has none (see `.cargo/config.toml`, wf-dq4i). `stack-budget.py` reads
it with a RISC-V parser that fails rather than guesses when it cannot
resolve a frame or a call under a task poll. The same ESP-NOW link as the S3.
