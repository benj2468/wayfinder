# nRF52840 dongle (PCA10059): baseline

Part of the footprint ledger (`ledger.md`). The method is that file's: every
figure is `--release`; flash is `.vector_table + .text + .rodata + .data` and
statics are `.data + .bss`, both from `readelf -SW`; stack is from
`scripts/stack-budget.py`. The build path was **38 characters** long, the same
conditions as the WL55 row (#377), the F411 page (`stm32f411.md`) and the DK
page (#383). The nightly build shared its `CARGO_TARGET_DIR` with the DK's
nightly build at the same commit, so only the board crate was rebuilt.

This page holds the dongle's detail. Its row belongs in `ledger.md`'s Boards
table, which is the one place a later run diffs against.

## The row

| Board | Toolchain | Commit | Flash (B) | Statics (B) | Heap reserved (B) | Stack region (B) | Deepest chain under a task poll (% of region) | Largest task poll (B, of budget) |
|---|---|---|---|---|---|---|---|---|
| nRF52840 dongle (802.15.4 + USB mgmt) | CI 1.96.1 | 1253ae09 | 339,208 of 905,216 (37.5%) | 101,668 of 262,136 | 32,768 | 160,304 | 39,140 (24%, limit 60%) | 11,084 of 28,854 |
| nRF52840 dongle (802.15.4 + USB mgmt) | nightly 1.99.0 (2026-08-13) | 1253ae09 | 339,816 of 905,216 (37.5%) | 101,436 of 262,136 | 32,768 | 160,536 | 42,684 (27%, limit 60%) | 14,348 of 28,896 |

The flash ceiling is `FLASH` in `bins/wayfinder-nrf52840-dongle/memory.x`:
884 KiB at `0x1000`, above Nordic's MBR and below the 8 KiB `DURABLE_STORE`
and the 128 KiB reserved for the Open Bootloader. That leaves **566,008 bytes
free** on CI's compiler and 565,400 on nightly. RAM starts 8 bytes in, for the
MBR's interrupt-forwarding word, hence 262,136. The statics exclude the
156-byte `.uninit` fault record. The task-poll budget is 18%, the same as the
DK's.

**This is the DK's image, to within 164 bytes.** Both boards run
`wayfinder_nrf::node::run` at the same `nrf52840` capacity profile with the
same heap, ring and links; the binary crates differ only in their pins, their
flash layout and the A/B slot the DK passes and the dongle does not (`None`,
design 31 §3.6). Against the DK's CI row (#383) the dongle is 164 bytes
smaller in flash (`.text` −16, `.rodata` −136, `.data` −12) and 12 bytes
smaller in statics. Every stack figure on CI's compiler is identical to the
DK's, to the byte.

**The gated and the flashed image disagree here as they do on the DK.** On
nightly, which `just build-nrf52840-dongle-release` flashes, the node task's
poll frame is 3,264 bytes larger than on CI's 1.96.1 (14,348 against 11,084)
and the deepest chain 3,544 bytes deeper. Both stay well inside their limits.
This is the third board measured for wf-pbkg (#377) and adds nothing new to it.

## Where it goes

Sections, bytes:

| Toolchain | `.vector_table` | `.text` | `.rodata` | `.data` | `.bss` | `.uninit` |
|---|---|---|---|---|---|---|
| CI 1.96.1 | 256 | 239,920 | 94,692 | 4,340 | 97,328 | 156 |
| nightly | 256 | 240,592 | 94,628 | 4,340 | 97,096 | 156 |

The ten biggest symbols, CI 1.96.1 (`nm -S --size-sort -C`, `__srodata` left
out because it is a section-start label, not an object). They are the DK's,
within a few bytes each:

| Bytes | Section | Symbol |
|---|---|---|
| 35,696 | bss | `wayfinder_nrf::node::run::POOL` (the node task's future, router inside) |
| 32,768 | bss | `wayfinder_nrf::init_platform::HEAP_MEM` (the heap) |
| 16,416 | bss | `wayfinder_log::ring::RING` (the `GetLogs` record ring) |
| 14,368 | text | `wayfinder::CentralRouter::handle_batman_frame` |
| 12,540 | text | `embassy_futures::join::MaybeDone::poll` (the node's driver/management join) |
| 12,216 | text | `embassy_executor::raw::TaskStorage::poll` (node task) |
| 10,876 | text | `batman::BatmanEngine::handle_rx` |
| 8,088 | text | `wayfinder_protos::service::handle_router_read` |
| 7,292 | text | `wayfinder_driver_core::handle_link_result` |
| 6,528 | text | `embassy_futures::join::MaybeDone::poll` (a second instance) |

Statics by owner are the DK's list (#383): the node task's future, the heap,
the ring, the USB NCM link (6,449), the alarm board (1,688), the 802.15.4
radio task and queue (1,280), the log filter (1,072), the RTT buffer (1,024),
the USB descriptors and the `tracing` callsites. The 31,344-byte
`UninitCell::write_in_place` frame, which builds the node task's future on the
stack once at spawn, is here too.

The unremapped nightly image holds 309 strings containing the checkout's path,
one fewer than the DK's 310. The remapped build was not repeated: the DK's
11,628 bytes (wf-v848) applies to within a string.

## Findings

- **No regression to report.** This is the dongle's first ledger row, and
  `origin/main` has not moved since the DK was measured at 1253ae09.
- **The dongle's RAM is not short, so neither the heap nor the ring is
  filed.** #383 named the 32 KiB heap and the 16 KiB ring as the first places
  to look here. The dongle has the DK's 256 KiB of RAM and its deepest stack
  chain uses a quarter of the region, so shrinking either buys headroom that
  nothing is asking for. The ring is also the dongle's only log history: it
  has no debug probe, so `GetLogs` is the only way to read a record.
- **An A/B layout fits.** Design 31 §3.6 puts the dongle's A/B layout last;
  #329 records the Open Bootloader's CRC check as the blocker. Flash is not.
  Design 31 §3.6 already fixes the dongle's slots: ACTIVE is 420 KiB
  (`0x08000..0x71000`, 430,080 bytes), DFU is 428 KiB, and design 40's 8 KiB
  revocation store sits at `0xDC000`. Today's 339,208-byte image leaves
  **90,872 bytes** free in ACTIVE on CI's compiler. §3.6's "about 93 KiB of
  headroom" was written against a 334,692-byte image (95,388 bytes free); it
  is now about 88.7 KiB, 4,516 bytes less. The DK's 488 KiB ACTIVE slot
  leaves 160,340. This is arithmetic on §3.6's table, not a built layout.
- **Not filed: the RTT sink on a board without a probe.** `wayfinder-nrf`
  takes `wayfinder-log`'s default features, so the dongle links the RTT text
  sink. CLAUDE.md says to choose this per binary, but on this board no
  debugger is attached to read RTT. A scratch build on nightly measured the
  saving. It turned off `sink-rtt` and replaced `fault.rs`'s six
  `rprintln!` calls, since the panic and HardFault handlers write to the same
  channel. Against the nightly row, flash was **1,524 bytes** smaller
  (`.text` −1,160, `.rodata` −364) and `.bss` **1,088 bytes** smaller (the
  1,024-byte channel buffer, `_SEGGER_RTT` and `PRINT_TERMINAL`). The stack
  region grew by the same 1,088 bytes, and the frames did not change. The
  cost is the panic and fault text a probe on the dongle's SWD pads would
  show, though the `.uninit` fault record survives the reset either way. At
  1,524 bytes of an 884 KiB region and 1 KiB of a 160 KiB stack region, the
  saving is not worth filing.

## Reproduce

Run from the repository root, and record how long `$PWD` is.

```bash
# CI's compiler: the stack figures come from the gate's own output.
just stack-budget-nrf52840-dongle
E=bins/wayfinder-nrf52840-dongle/target/thumbv7em-none-eabihf/release/wayfinder-nrf52840-dongle
readelf -SW $E           # .vector_table .text .rodata .data .bss .uninit
nm -S --size-sort -C $E | tail -25

# The devShell's nightly, which `just build-nrf52840-dongle-release` flashes.
T=$PWD/target/fp-fresh
(cd bins/wayfinder-nrf52840-dongle && CARGO_TARGET_DIR=$T cargo build --release --locked)
N=$T/thumbv7em-none-eabihf/release/wayfinder-nrf52840-dongle
python3 scripts/stack-budget.py $N --memory-x bins/wayfinder-nrf52840-dongle/memory.x \
  --chip nrf52840 --task-poll-pct 18
strings $N | grep -c "$PWD"

# The RTT-sink scratch measurement. It edits the tree, so revert it afterwards.
sed -i 's|^wayfinder-log = { path = "../wayfinder-log" }|wayfinder-log = { path = "../wayfinder-log", default-features = false, features = ["ring"] }|' \
  libs/wayfinder-nrf/Cargo.toml
sed -i 's|rtt_target::rprintln!(|let _ = core::format_args!(|' libs/wayfinder-nrf/src/fault.rs
(cd bins/wayfinder-nrf52840-dongle && CARGO_TARGET_DIR=$PWD/../../target/fp-nortt cargo build --release)
git checkout libs/wayfinder-nrf bins/wayfinder-nrf52840-dongle/Cargo.lock
```
