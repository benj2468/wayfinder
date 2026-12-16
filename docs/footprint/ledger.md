# Footprint ledger

The measured cost of each board's image, kept by the footprint-engineer
(`scripts/agents/footprint-engineer.md`). Every number names the commit it was
measured at and the command that produced it, so a later run can reproduce it
and a regression is a diff against this file.

All figures are `--release`, the build that is flashed. Flash is `.vector_table
+ .text + .rodata + .data`, statics are `.data + .bss`, both from `readelf -SW`.
Stack headroom is from `just stack-budget`.

**The build directory is part of the measurement.** The image embeds absolute
source paths: `tracing` names each callsite `event <absolute path>:<line>`, and
the WL55 relay carries 220 of them. Every character of the checkout's path
costs about 220 bytes of `.rodata`, so the same tree builds a different flash
size in CI's checkout, in the Nix sandbox and in each developer's clone
(wf-v848). The Boards rows below were built in a checkout whose absolute path
is **38 characters** long, with a fresh `CARGO_TARGET_DIR`. A later run
either builds at a path of the same length or corrects by 220 bytes per
character (more if callsites were added). Statics and stack do not depend on
the path.

A path of the same length is not enough for nightly's flash to the byte. The
principal rebuilt the nightly row at a4de2b99 in another 38-character checkout
and got 214,176 against this ledger's 214,360: every section identical but
`.text`, 184 bytes smaller, in both the plain and the path-remapped build.
`.text` has moved with the build location three times now (16 bytes for a
warm `target/`, 200 for the series' scratch checkout, 184 here), and only on
nightly; the CI row matched across both checkouts. The cause is not traced
(a guess: the path feeds cargo's per-crate metadata hash, which renames
symbols and reorders fat LTO's layout). **So the nightly flash figure is good
to about ±200 bytes between checkouts, and a flash delta under that is noise**,
in the Boards table as much as in the series below.

**The toolchain is part of the measurement.** `just stack-budget-*` builds on
CI's Rust 1.96.1 (`_ci-rust` in the `justfile`, wf-178). Every image that is
actually flashed is built on the devShell's fenix nightly: `just build-*`, and
`nix/firmware.nix` behind the HIL archive. The two compilers give different
images (see the WL55's notes below, and wf-pbkg). The table records both. A
later run compares like with like: the **CI** row against the CI row, the
**nightly** row against the nightly row.

## Boards

| Board | Toolchain | Commit | Flash (B) | Statics (B) | Heap reserved (B) | Stack region (B) | Deepest chain under a task poll (% of region) | Largest task poll (B, of budget) |
|---|---|---|---|---|---|---|---|---|
| WL55JC (relay) | CI 1.96.1 | a4de2b99 | 213,956 of 258,048 (82.9%) | 30,024 of 65,536 | 2,048 | 35,512 | 18,932 (53%, limit 60%) | 1,252 of 4,261 |
| WL55JC (relay) | nightly 1.99.0 (2026-08-13) | a4de2b99 | 214,360 of 258,048 (83.1%) | 29,452 of 65,536 | 2,048 | 36,080 | 15,452 (43%, limit 60%) | 1,236 of 4,329 |

STM32F411, nRF52840 DK and dongle: not measured yet (roadmap P.1, one board per
PR). ESP32/ESP32-S3: the Espressif toolchain is not installed on this box, so
they are left out.

### WL55JC at a4de2b99: where it goes

The flash ceiling is `FLASH` in `bins/wayfinder-wl55jc/memory.x`, 252 KiB. The
top 4 KiB of the part is the durable identity store. The image leaves
**44,092 bytes of flash free** on CI's compiler and 43,688 bytes on nightly.

Sections, bytes (`readelf -SW`, 38-character build path):

| Toolchain | `.vector_table` | `.text` | `.rodata` | `.data` | `.bss` |
|---|---|---|---|---|---|
| CI 1.96.1 | 312 | 154,016 | 55,692 | 3,936 | 26,088 |
| nightly | 312 | 153,988 | 56,124 | 3,936 | 25,516 |

The same nightly build with the checkout remapped to `.`
(`--remap-path-prefix=<checkout>=.`) has 48,092 bytes of `.rodata` and
206,328 of flash: **8,032 bytes of the image is the checkout's path**. A
nightly build into a `target/` that already held artifacts from other commits
came out 16 bytes larger in `.text` than the fresh one; the figures here are
from a fresh `CARGO_TARGET_DIR`.

The ten biggest symbols, CI 1.96.1 (`nm -S --size-sort -C`):

| Bytes | Section | Symbol |
|---|---|---|
| 22,340 | text | `wayfinder_embedded_driver::Driver::run_once::{{closure}}` |
| 17,800 | bss | `wayfinder_wl55jc::__embassy_main::POOL` (the main task's future, router inside) |
| 13,964 | text | `wayfinder::CentralRouter::handle_batman_frame` |
| 10,564 | text | `batman::BatmanEngine::handle_rx` |
| 5,024 | text | `embassy_executor::raw::TaskStorage::poll` (main task) |
| 4,416 | text | `embassy_executor::raw::TaskStorage::poll` (radio task) |
| 4,398 | text | `blake2::Blake2sVarCore::compress` |
| 3,840 | text | `curve25519_dalek::…::Scalar29::mul` |
| 2,848 | text | `wayfinder_wl55jc::radio::transmit::{{closure}}` |
| 2,448 | text | `<wayfinder_log::fmt::Wide128 as Debug>::fmt` |

Statics, by owner (CI 1.96.1, 30,024 bytes):
- 17,800: the main task's future (`__embassy_main::POOL`), which holds the
  `CentralRouter` and the driver. Design 37 covers what is inside it.
- 2,048: the heap (`HEAP_MEM`, `HEAP_SIZE_BYTES` in `src/main.rs`).
  `tracing-core` is its only user while the relay has no management port.
- 1,680: the radio task's future (`radio::radio_task::POOL`). It is 1,104 on
  nightly.
- 1,072: `wayfinder_log::filter::FILTER`, in `.data`.
- 2,824: 234 `tracing` `__CALLSITE` records (233 of 12 bytes, one of 28), in
  `.data`. These are the bulk of the 3,936-byte `.data`, which costs its size
  twice: once in RAM and once in flash for its initialiser. Each has a 64-byte
  `Metadata` in `.rodata` too (233 × 64 = 14,912 bytes of flash), besides the
  path string above. That is the price of the runtime log filter, so it is a
  note rather than a bean.
- the rest: embassy's time driver and executor state, the radio channels, the
  fragment reassembler.

Not yet followed up: `Wide128`'s `Debug` formatter is 2,448 bytes of flash on a
board whose only log sink is RTT. Whether anything reachable formats a 128-bit
value has not been checked, so there is no bean for it yet.

### Reproduce

```bash
# CI's compiler: the stack figures come from the gate's own output.
just stack-budget-wl55jc
E=bins/wayfinder-wl55jc/target/thumbv7em-none-eabi/release/wayfinder-wl55jc
readelf -SW $E           # .vector_table .text .rodata .data .bss
nm -S --size-sort -C $E | tail -10

# The devShell's nightly, which is what `just build-wl55jc` and
# `nix/firmware.nix` flash. A fresh target dir, so it cannot clobber the CI ELF
# and does not reuse artifacts from other commits.
T=$PWD/target/fp-fresh
(cd bins/wayfinder-wl55jc && CARGO_TARGET_DIR=$T cargo build --release --locked)
N=$T/thumbv7em-none-eabi/release/wayfinder-wl55jc
python3 scripts/stack-budget.py $N --memory-x bins/wayfinder-wl55jc/memory.x \
  --chip stm32wl55jc --task-poll-pct 12

# How much of the flash is the checkout's path.
R=$PWD
strings $N | grep -c "$R"
(cd bins/wayfinder-wl55jc && CARGO_TARGET_DIR=$R/target/fp-remap \
  RUSTFLAGS="-C link-arg=-Tlink.x -C link-arg=-Tdefmt.x --remap-path-prefix=$R=." \
  cargo build --release --locked)
```

Run all of it from the repository root, and say how long `$PWD` is when you
record the result (see the build-directory paragraph at the top). `RUSTFLAGS`
replaces the board's `rustflags` in `.cargo/config.toml` rather than adding to
them, hence the repeated `-T` arguments.

## Notes

Changes that explain a jump in the table above, intended or not, newest first.

### WL55JC, 2026-10-18 → 2026-12-16 (a15dc4b6 → a4de2b99)

There is no earlier ledger row. The previous figure is design 28 §2's relay
image (28,008 bytes of statics, measured at a15dc4b6). I rebuilt every commit in
between that touches a crate this board links, all on the same nightly
(1.99.0, 2026-08-13) and all in one scratch checkout, and recorded flash,
statics and both task pools.

**The flash column's absolute values are not the Boards table's.** That
checkout sat 13 characters deeper than the Boards rows' (51 against 38), which
puts more path into `.rodata`. The endpoint is 216,984 here against 214,360 in
the Boards table: `.rodata` is 2,824 bytes bigger (58,948 against 56,124), which
is the path (220 × 13 = 2,860 estimated), and `.text` is 200 bytes smaller
(153,788 against 153,988), which this run did not trace. The series reused one
`target/` across commits, and a warm `target/` moved `.text` by 16 bytes in this
run's own check, so treat flash deltas under about 200 bytes as noise. The deltas are like for like, except that
a commit adding or removing a `tracing` callsite moves its path string with it
and so carries about 50 bytes per callsite of this checkout's path.

Nor is the baseline row design 28's: 224,196 / 28,024 here against
219,348 / 28,008 there. Design 28 measured #94's branch with `size`, whose
text + data is the same four sections as this ledger's sum, so the method is not
the cause. Its build path is unrecorded, and it was built on the nightly
`flake.lock` pinned then (fenix a0b1aef6, against b9c35c53 now). Path and
compiler together explain 4,848 bytes of flash and 16 of statics; this run
cannot split them without design 28's checkout.

| Commit | Flash Δ | Statics Δ | What |
|---|---|---|---|
| a15dc4b6 | 224,196 | 28,024 | baseline (design 28's commit) |
| 0ed51475 | +996 | +476 | #111 stops capacity churn resetting Trickle: the main pool +464 |
| c0a6fdd4 | +432 | +200 | #156's replay window: the main pool +200 |
| 031e8f62 | +624 | +140 | #173 keeps the replay guard on a reordered proof: the main pool +128 |
| bd1043e8 | +3,708 | +488 | #165 routes an open mesh only over two-way links: the main pool +464 |
| df1838ce | −9,852 | 0 | #211 builds SHA-512 rolled |
| d53c4b69 | −3,512 | 0 | #203 logs rx records by field, not by struct dump |
| c1f17f68 | −2,616 | 0 | #354 folds the throughput EWMA in fixed point and drops soft-float |
| the other 26 | +3,008 total | +124 total | none more than 1,024 bytes of flash or 36 bytes of statics |
| **a4de2b99** | **216,984 (−7,212)** (51-char path) | **29,452 (+1,428)** | |

**Verdict: no regression.** Statics grew 1,428 bytes, 1,296 of it in the main
task's future. Each step comes from a fix that added router state on purpose
(Trickle bookkeeping, the replay windows, the two-way link check), and no one
commit added more than 488 bytes. Flash shrank by 7 KB because of three
deliberate cuts. The stack region shrank by the same 1,428 bytes. The deepest
chain still sits at 53% of its region against the 60% limit on CI's compiler.

**The toolchain gap, at a4de2b99.** CI's 1.96.1 builds the radio task's future
576 bytes larger than nightly does (1,680 against 1,104), and the deepest stack
chain 3,480 bytes deeper (`Driver::run_once`'s frame is 9,856 bytes against
6,448). Flash is nearly a wash: nightly's image is 220 to 404 bytes bigger at
the same path length (214,176 or 214,360 against 213,956, depending on the
checkout; see the method). The stack gate is therefore
stricter than the image that ships today, but nothing holds it to that
direction: wf-178 recorded the same pair at 49% and 67%. Filed as wf-pbkg.
