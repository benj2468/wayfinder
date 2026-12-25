# CLAUDE.md — ESP32-S3 firmware

**bins/wayfinder-esp32s3** — the ESP32-S3 (Xtensa LX7, so **still the
fork**), the same node as the ESP32 with one structural difference: its
management API rides the **on-die USB-Serial-JTAG**, a CDC-ACM port with no
bridge chip. `espflash` flashes through that same CDC-ACM port (resetting
the part into its ROM download mode), and the controller's JTAG half is what
`probe-rs` attaches through, so one cable flashes, debugs and manages it,
and UART0 is free (it carries only `esp-backtrace`, pinned
to `esp-println`'s `uart` feature so a panic is not written into a
management frame by choice). Two things that are easy to get wrong: an
async write to that port **blocks until the host reads**, so a client that
vanishes mid-reply parks the serve loop (not the router — they are
`join`ed) until the next one drains the leftover; and its `linkall.x` makes
the flash `.text` segment `RWE`, which is a link-script artifact silenced by
`--no-warn-rwx-segments` in `.cargo/config.toml`, not a fault. Same capacity
profile as the ESP32 on purpose, and the same ESP-NOW link. Its 96 KiB heap is
in the same DRAM as its stack, which is 125,944 bytes in today's release image
(`just stack-budget-esp32s3`: deepest chain 29%).
