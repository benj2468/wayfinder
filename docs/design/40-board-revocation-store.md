# 40: Where each board keeps its revocation list

**Status:** Accepted by Ben on 2026-12-21, for every board: the layouts in §3,
and the ESP32's store as a partition of its own (§9.2, option A). Ben decided
§9.1 and the dongle's DFU question (§3.3) on 2026-12-05. It is the board half of #185 (design 03
§3.1.5 step 5, the last slice of P1 #105), built as the PRs in §8.

**Scope:**

- **Changed:**
  - `libs/wayfinder-memory-layout`: the layout gate learns a second store
    region, `REVOCATION_STORE`, and writes its base for the firmware.
  - `bins/wayfinder-nrf52840`, `bins/wayfinder-nrf52840-dongle`,
    `bins/wayfinder-wl55jc`: `memory.x` gains the region, and `main.rs` hands
    a `BoardRevocations` over it to `Driver::set_revocation_store`.
  - `bins/wayfinder-esp32`: `partitions.csv` splits the `wayfinder` partition
    in two, and `main.rs` does the same wiring.
  - `docs/design/31-firmware-update.md` §3.6: the DK, dongle and ESP32 tables
    are recomputed around the new region (§5).
- **Not touched:**
  - `libs/wayfinder-embedded-driver`. `RevocationStore`, `BoardRevocations`
    and the failure policy shipped in #196.
  - The identity store. Every board keeps its `DURABLE_STORE_BASE` and its
    `NodeRecord` exactly where they are.
  - Any wire format. Nothing a node sends to another node changes.
  - The STM32F411. It keeps no identity and runs no auth, so it has nothing
    to revoke.

## 1. Motivation

A board forgets every revocation it held when it resets. Design 03 §3.1 says
why that matters: a node that was told a member is revoked, then loses power,
admits that member again until the record reaches it a second time. The
attacker who wants that only needs to cut the power.

#196 shipped everything a board needs except a place to put the list.
`BoardRevocations<S, B>` takes any `DurableStore`, and design 03 §3.1.1 says it
must be **a second A/B page pair, never the node record's page**. On a
Cortex-M board that pair is a `memory.x` region. On the ESP32 it is a
partition. Either way it is a flash-layout change, and under the firmware
lane's rules a layout change is written down and accepted before code: a wrong
one erases the identity store or the image, and nothing on the host can see
it.

## 2. Goals and non-goals

**Goals:**

- Each board that holds an identity gets a revocation store that cannot
  overlap its image, its identity store or a bootloader's flash, and the build
  fails if it does.
- An image built under the new layout keeps the node's identity, with no
  re-enrolment and no manual erase.
- Design 31's A/B firmware slots still fit around it.

**Non-goals:**

- Changing what is stored. The blob is design 03 §3.1.1's revocation log,
  encoded by `wayfinder-auth`, and its size is set by each board's capacity
  profile.
- Peer catch-up and CA pull (design 03 §3.2–§3.7). A store only keeps what the
  board already learned.

## 3. Design

### 3.1 The rule: directly below the identity store

On every Cortex-M board, the revocation store is the **two erase pages directly
below `DURABLE_STORE`**, and `FLASH` shrinks by the same amount. The image
stays one contiguous region from its origin up, and the two stores sit together
at its top. That keeps design 31's ACTIVE and DFU slots contiguous (§5). It
also keeps the store out of the part of flash an image grows into.

The blob fits in one page with room to spare. It is
`3 + 92 × records` bytes (`revocation_log_len`), and `FlashStore` takes 16
bytes of header per page:

| board | records | blob | page | page payload | records a page could hold |
|---|---|---|---|---|---|
| nRF52840 DK, dongle | 8 | 739 B | 4 KiB | 4,080 B | 44 |
| ESP32 | 8 | 739 B | 4 KiB | 4,080 B | 44 |
| STM32WL55 | 4 | 371 B | 2 KiB | 2,032 B | 22 |

Two pages is therefore the floor `FlashStore` sets, not a size the blob needs.
A later profile with more records fits without moving anything.

### 3.2 nRF52840 DK

**Since this was written the DK moved to design 31's A/B layout**, which left
`0xFC000..0xFE000` free for this store. So the store takes that gap, and no
other region changes. The table below is the single-image layout it was first
proposed against; §5 has the one that ships.

| region | today | proposed |
|---|---|---|
| `FLASH` | `0x00000..0xFE000` (1016 KiB) | `0x00000..0xFC000` (1008 KiB) |
| `REVOCATION_STORE` | — | `0xFC000..0xFE000` (8 KiB) |
| `DURABLE_STORE` | `0xFE000..0x100000` | unchanged |

Today's `--release` image is 338,544 bytes (about 331 KiB), so `FLASH` keeps
677 KiB of headroom.

### 3.3 nRF52840 dongle

| region | today | proposed |
|---|---|---|
| Nordic MBR | `0x00000..0x01000` | unchanged |
| `FLASH` | `0x01000..0xDE000` (884 KiB) | `0x01000..0xDC000` (876 KiB) |
| `REVOCATION_STORE` | — | `0xDC000..0xDE000` (8 KiB) |
| `DURABLE_STORE` | `0xDE000..0xE0000` | unchanged |
| Open Bootloader | `0xE0000..0x100000` | unchanged |

**The dongle's one open question is Nordic DFU.** The Open Bootloader keeps an
*app data* area directly below itself, which a DFU update must not erase. Its
size is fixed when the bootloader is built, and this repo does not record which
build the dongles carry. If the area is smaller than four pages, a DFU flash
could erase the lower revocation page, or (if it is under two pages) the
identity store, which would already be a bug today. No board-free check can
answer this, so the dongle PR asks Ben for a HIL step (§7): enrol, revoke,
reflash over DFU, and confirm both the identity and the revocation survive.

A lost revocation page is the safe kind of loss. `FlashStore` sees an erased
page as empty, so the board boots with the list it last saved to the other
page, or with no list at all. It never bricks.

**What each outcome of that HIL step decides.** The dongle PR is not held on
the answer. **Decided by Ben, 2026-12-05: the dongle ships in every outcome
below.** The table stays as the record of what was weighed. Three results are
possible:

| HIL result after a DFU reflash | Decision |
|---|---|
| identity and list both survive | Ship. Record the result in the dongle's `memory.x` comment. |
| identity survives, list lost (one page or both) | **Ship anyway (recommended).** File an issue to record the bootloader build and its app-data size. |
| identity lost too | Ship. File a `fix(nrf-dongle)` bug: this is a defect that exists today, and this PR does not change it. |

The reasoning for the middle row: a list lost to DFU only puts the board back
where it is today, and only on a DFU reflash, which is a deliberate act at a
bench. The list then comes back as neighbours re-flood their records. Every
ordinary reset still keeps the list. Holding the PR would leave the dongle
losing its list on *every* reset, which is strictly worse. Moving the store
lower does not help either, because the area the bootloader keeps is below
the bootloader, and its size is the thing we do not know. The dongle's
`memory.x` comment then says that a DFU reflash drops the revocation list.

### 3.4 ESP32: a partition of its own

The `wayfinder` partition is 64 KiB, and `FlashStore` uses two of its sixteen
pages. Its comment in `partitions.csv` says the rest is "unused, not a second
store". This design keeps that true. It does **not** put the revocation store
at a hard-coded offset inside `wayfinder`, because then `partitions.csv` would
stop being the one statement of where things live. Instead it splits the
partition:

```
wayfinder,   data, undefined, 0x3F0000, 0x8000,
wf_revoke,   data, undefined, 0x3F8000, 0x8000,
```

- `wayfinder` keeps its offset. `identity.rs` finds it by label, so the
  identity is unaffected. It keeps eight pages and uses two.
- `wf_revoke` is found by label the same way, through the same table lookup
  `identity.rs` already does. That lookup becomes a shared helper taking the
  label.
- This is the option §9.2 recommends, and §9.2 compares it with pages
  inside `wayfinder`, including what a board on the old table does.
- `espflash` writes the partition table on every `just flash-esp32`, and
  erases only what it writes. So the split takes effect on the next ordinary
  flash, and the identity seed at `0x3F0000` survives it.
- The ESP32-S3 and ESP32-C6 get the same split. Their tables had the 64 KiB
  `wayfinder` partition too, and all three boards share the code in
  `libs/wayfinder-esp`.
- Design 31 notes that an OTA cannot change the table it is staged by. Doing
  the split now, before OTA ships, costs nothing. Doing it after would cost
  every ESP32 a cable reflash.

### 3.5 STM32WL55

| region | today | proposed |
|---|---|---|
| `FLASH` | `0x08000000..0x0803F000` (252 KiB) | `0x08000000..0x0803E000` (248 KiB) |
| `REVOCATION_STORE` | — | `0x0803E000..0x0803F000` (two 2 KiB pages) |
| `DURABLE_STORE` | `0x0803F000..0x08040000` | unchanged |

This is the part where the 4 KiB is not free. On `main` at `dfbaf847`, the
relay image at `--release` uses 216,440 bytes of flash (`.vector_table` 312 +
`.text` 156,420 + `.rodata` 55,784 + `.data` 3,924, read with `readelf -SW`).
Today's headroom under `FLASH` is 41,608 bytes; it would be 37,512. Design 28 measured the
management port 42.1 KiB over this part's flash (against an older, larger
relay), so #75 needs every kilobyte it can find. **Decided by Ben,
2026-12-05 (§9.1): the WL55 gets its store now, as the last board.**

### 3.6 The layout gate

`libs/wayfinder-memory-layout` reads `memory.x` today and allows exactly
`FLASH`, `RAM` and, on a board with a store, `DURABLE_STORE`. It changes like
this:

- `Part::has_store: bool` becomes a list of the store regions the board must
  declare. The DK, dongle and WL55 name `DURABLE_STORE` and
  `REVOCATION_STORE`. The STM32F411 names none.
- Every store region gets the checks `DURABLE_STORE` gets now: inside the part,
  page-aligned, exactly `STORE_PAGES` pages, outside every reserved range, and
  not overlapping `FLASH`. A new check also stops two stores overlapping each
  other.
- A region the board does not name is still an error. A `memory.x` that adds a
  store the firmware does not use fails the build, like one that omits a store
  it does use.
- `build_script` writes `REVOCATION_STORE_BASE` beside `DURABLE_STORE_BASE`.
  `main.rs` `include!`s it. Nothing in the firmware repeats an offset.

The gate's unit tests are written first. They cover the two stores
overlapping, one store inside `FLASH`, a missing second store, and a second
store on a board that names one.

### 3.7 Wiring on a board

Each board does what #196's description lays out:

1. Open a `FlashStore` at `REVOCATION_STORE_BASE` (or `wf_revoke`'s offset)
   over the same flash peripheral the identity store uses. Both stores are
   opened at bring-up and used from the one driver task, so they never write at
   the same time.
2. `BoardRevocations::load(store, buf)` with a `static` buffer of
   `revocation_log_len(records)` bytes. It erases an undecodable blob, starts
   empty and alarms (design 03 §10.8, as #196 implemented).
3. `driver.set_revocation_store(...)` before `run`/`run_with_mgmt`.

On the nRF boards that wiring lives in `libs/wayfinder-nrf`'s `node::run`. The
boards differ only in the base they pass in.

**Sharing the flash peripheral.** Today each identity store owns its flash
driver by value: `FlashStore<Nvmc<'static>>` in
`libs/wayfinder-nrf/src/identity.rs`, `Flash::new_blocking` in
`bins/wayfinder-wl55jc/src/identity.rs`, and `FlashStorage<'static>` in
`libs/wayfinder-esp/src/identity.rs`. Two stores cannot both own it.

**Decision: `embassy_embedded_hal::flash::partition::BlockingPartition`, the
same on all three boards.** The board puts its flash driver in a
`StaticCell<Mutex<NoopRawMutex, RefCell<F>>>` once at bring-up. Each store is
then a `FlashStore<BlockingPartition<'static, NoopRawMutex, F>>` over its own
partition: `(DURABLE_STORE_BASE, 2 pages)` and
`(REVOCATION_STORE_BASE, 2 pages)`, or the two partitions' offsets on the
ESP32. Each `FlashStore` is opened at offset 0 of its partition.

Why this one:

- **It is already in every board's dependency graph.** `embassy-embedded-hal`
  0.6.0 and `embassy-sync` 0.8 are in all four boards' `Cargo.lock` today
  (the nRF boards, the WL55 and the ESP32). So it adds no crate, and the
  mechanism is identical on three HALs, since it is generic over
  `embedded_storage::NorFlash`.
- **Each store is bounded to its own region.** A partition refuses any access
  past its size with `OutOfBounds`. So a `FlashStore` bug or a wrong base can
  no longer write into the other store. The two hand-written alternatives give
  no such check.
- **`NoopRawMutex` is enough.** Both stores are opened at bring-up and then
  used only from the one driver task, so nothing contends for the lock. A
  re-entrant borrow would panic in `RefCell`, but no path holds one store's
  borrow while calling the other: each `NorFlash` call takes the lock and
  returns it.

Rejected: two `&'static mut` handles to one driver (aliasing, not
expressible), and changing `FlashStore` to borrow the flash per call (a
behaviour change to `libs/wayfinder-storage`, a shared crate outside this
lane, to get what the partition already gives).

The cost is a `RefCell` flag check and a bounds check per flash call, and one
more generic instantiation of `FlashStore`. Each board PR quotes flash before
and after (§7). **The rule if that measurement surprises:** on the WL55 only,
if the change costs more than 1 KiB of flash over the store itself, the PR says
so and §9.1 is put back to Ben with the number. On the other boards
the cost is accepted, since they have hundreds of KiB of headroom.

**Which shared crates this touches.** `libs/wayfinder-nrf` (both nRF boards'
`identity.rs` and `node::run`, which are in this lane) and
`libs/wayfinder-memory-layout` (the gate, §3.6). It does not change
`libs/wayfinder-storage` or `libs/wayfinder-embedded-driver`: `FlashStore`,
`BoardRevocations` and `set_revocation_store` are used as they are.

## 4. Correctness and edge cases

- **First boot on the new layout.** On the DK the region was erased flash or
  stale bytes, never code: today's image ends near `0x53000`. On the dongle
  and the WL55 the same holds. `FlashStore` treats a page whose magic does not
  match as empty. The board starts with an empty list, which is today's
  behaviour, and saves the first time the list changes.
- **Identity across the change.** `DURABLE_STORE` does not move on any board,
  and the ESP32's `wayfinder` partition keeps its offset. A probe flash erases
  only the sectors the image occupies. So no board needs re-enrolment.
- **Downgrade.** An older image ignores `REVOCATION_STORE`. On the DK, dongle
  and WL55 its `FLASH` covers the region, but nothing places code that high,
  so the pages survive. Upgrading again loads the saved list. On the ESP32,
  flashing an old image also writes the old table back, and `wf_revoke`'s
  bytes become unused space at the top of `wayfinder`. Upgrading again finds
  them. A stale list is safe to load: records only cancel what they name, and
  an expired one is pruned once the clock proves it (design 03 §3.1.2).
- **Corrupt blob.** `BoardRevocations` erases it, starts empty and raises
  `RevocationNotDurable` (#196). It never bricks.
- **Wear.** Design 03 §3.1.4 budgets saves at a burst of 8, then one per six
  hours. Under constant churn that is about 1,460 writes a year, spread over
  two pages: about 730 erases per page per year. The nRF52840 and the STM32WL
  are rated for 10,000 cycles, so constant churn reaches the rating in about
  13 years. Without churn there are almost no writes. The ESP32's SPI flash
  is rated for 100,000.
- **Stack and statics.** `sync` runs on the driver loop, in the frame of
  `run_once`/`run_once_with_mgmt`. Each board PR runs `just stack-budget` (or
  `stack-budget-esp32`) and quotes statics before and after. The buffer is
  739 bytes, or 371 on the WL55.

## 5. Design 31's tables

Design 31 §3.6 assumes `DURABLE_STORE` starts at the top of the space ACTIVE
and DFU share. That space is now 8 KiB smaller on the nRF boards. `embassy-boot`
needs DFU to be at least ACTIVE plus one page. This PR updates design 31 to
these numbers (still assuming a 24 KiB bootloader):

**DK:** ACTIVE `0x07000..0x81000` (488 KiB), DFU `0x81000..0xFC000` (492 KiB),
then `REVOCATION_STORE` and `DURABLE_STORE`.

**Dongle:** ACTIVE `0x08000..0x71000` (420 KiB), DFU `0x71000..0xDC000`
(428 KiB, one spare page), then `REVOCATION_STORE` and `DURABLE_STORE`. ACTIVE
keeps 95,388 bytes (about 93 KiB) of headroom over the dongle's own
`--release` image, which is 334,692 bytes on `main` at `dfbaf847`
(`.vector_table` 256 + `.text` 236,880 + `.rodata` 93,228 + `.data` 4,328,
read with `readelf -SW`).

**ESP32:** the OTA table gains `wf_revoke` beside `wayfinder`. Neither moves.

## 6. Security

- The store holds signed records only. A record read back is verified again by
  the router's restore path, exactly as a record heard over the air. A flash
  write by an attacker with physical access cannot admit anyone. It can only
  erase the list, and the same attacker can already reflash the board.
- Losing the list after a reset is the attack this closes. The power-cut
  argument in design 03 §3.1.2 is why the restore runs before the first frame
  under any clock posture, and #196 already does that.

## 7. Testing

Without a board:

- `libs/wayfinder-memory-layout`: the failing gate tests of §3.6 first, then
  the change. `cargo nextest run -p wayfinder-memory-layout`.
- Each board PR: `just build-<board>` and `just clippy-<board>` at
  `--release`. The gate itself runs in `build.rs`, so a bad `memory.x` fails
  there. Also `just stack-budget`, and flash and statics before and after,
  read from the ELF.
- ESP32: `just build-esp32`, `just clippy-esp32` and
  `just stack-budget-esp32`, if the Espressif toolchain is present.

With a board (Ben's HIL run, one per board PR):

1. Flash the old image, enrol the board, and note its MAC.
2. Flash the new image. The board keeps its MAC and its credential.
3. Revoke a member through the CA, and confirm the board refuses it.
4. Reset the board. Confirm it still refuses that member **before** any
   neighbour has re-flooded the record. Isolating it from the CA for the reset
   is the cleanest way to show that.
5. Dongle only: repeat step 4 across a Nordic DFU reflash (§3.3).

## 8. Order of work

One PR each, in this order:

1. The layout gate (§3.6), test-first. No board changes behaviour: each board
   adds `REVOCATION_STORE` to its `Part::stores` in its own PR.
2. The DK.
3. The dongle, with the DFU step in its HIL plan.
4. The ESP32 (`partitions.csv`).
5. The WL55 (§9.1, decided: yes, last).

Each board PR needs Ben's HIL run before merge.

## 9. Decisions

### 9.1 Does the WL55 get a store now? Decided

**Decided by Ben, 2026-12-05: yes, as the last board (option A).** The options
stay here as the record.

- **A (chosen): yes, last.** It is authenticated (its credential is durable,
  `bins/wayfinder-wl55jc/src/main.rs`), so a reset relay forgets revocations
  exactly like an nRF. 4 KiB is about 10% of the gap design 28 measured for
  the management port, and #75 can still take it back if the port lands and
  needs it.
- **B: not until #75 is settled.** The relay would keep forgetting revocations
  on a reset until then, and design 28 §9 owns the trade-off.

The dongle's DFU question (§3.3) was decided the same day: ship in every HIL
outcome.

### 9.2 The ESP32's store: its own partition, or pages inside `wayfinder`? Decided

**Decided by Ben, 2026-12-21: a partition of its own (option A).** The ESP32's
`partitions.csv` already declares it: `wf_revoke` landed with design 31's OTA
table, unused until the board is wired. The comparison stays here as the record.

Ben asked (2026-12-05) whether all boards should be consistent, and what each
option costs.

**What "consistent" means here.** On every Cortex-M board, each store is its
own named region in `memory.x` (`DURABLE_STORE`, `REVOCATION_STORE`), the
firmware learns its base from that file through the gate (§3.6), and no Rust
source states an offset. `partitions.csv` says of itself that it is to the
ESP32 what `memory.x` is to the Cortex-M boards. So the consistent ESP32
layout is **one named partition per store**: `wayfinder` for the identity,
`wf_revoke` for the list, each found by label. Pages inside `wayfinder` are
the ESP32 form of the alternative §10 rejects for the Cortex-M boards, "a
larger shared store region carved into sub-stores in Rust": one declared
region, two stores, and the split between them written in code.

The comparison:

| | **A: `wf_revoke` partition** (§3.4) | **B: pages inside `wayfinder`** |
|---|---|---|
| Where the offset is stated | `partitions.csv` only. Rust asks for the label. | `partitions.csv` for the partition, and Rust for the page offset inside it (for example `wayfinder` + `0x2000`). |
| What bounds each store | `BlockingPartition` is built from the table's own offset and length for each label, so each bound comes from the table. | `BlockingPartition` bounds come from Rust constants. A wrong constant puts the list's pages over the `NodeRecord`'s, and nothing checks it. |
| Same shape as the Cortex-M boards | Yes: one declared region per store. | No: the §10 shape the gate was built to rule out. |
| Partition-table change | Yes, `wayfinder` goes from `0x10000` to `0x8000` and `wf_revoke` takes the other half. | None. `partitions.csv` only changes its comment ("unused, not a second store" stops being true). |
| Cost of that change now | Nothing extra. `just flash-esp32` writes the table on every flash, and no OTA path exists yet. | — |
| Cost after design 31's OTA ships | Every board in the field needs one cable reflash, because an OTA cannot change the table it is staged by. Design 31's OTA table is itself a table change that already needs that reflash, and it already carries `wf_revoke`, so doing both together, now or with design 31, costs one reflash in total. | Nothing: the pages are inside a partition that already exists. |
| The identity at `0x3F0000` | Untouched. `wayfinder` keeps its offset and its label. Its first two pages, the only ones `FlashStore` uses, are inside the new `0x8000` size. | Untouched, so long as the Rust page offset is right. Its safety depends on that constant. |
| New firmware on a board with the old table | No `wf_revoke` label is found. The board logs `error!`, raises `RevocationNotDurable` and runs with no store: the list is kept in memory, which is today's behaviour. The identity is found separately by its own label, so it loads as usual. It never bricks. | Works: the pages exist on any table that has `wayfinder`. |
| Old firmware on a board with the new table | Covered in §4, Downgrade. | Old firmware ignores the pages, as in §4. |

When can a board have new firmware and the old table? Through `just
flash-esp32`, never: its runner always writes `partitions.csv`. Only through
an OTA that ships before the split, or a hand-run `espflash` without the
table. Option A's old-table case is therefore the case of a mistake, and
option A degrades to today's behaviour when it happens.

**Recommendation: A, a `wf_revoke` partition (unchanged).** It is the option
that makes the ESP32 consistent with the other boards. Its one real cost, a
table change, is free today and shares design 31's one reflash if it waits.
Its failure mode on a stale table is today's behaviour, loudly. B's advantage,
no table change, is only worth something after OTA has shipped. B's cost lasts:
an offset in Rust that nothing checks, next to the identity store it could
overwrite.

If Ben prefers B, §3.4 changes to a page offset inside `wayfinder` and design
31's table keeps `wayfinder` at `0x10000` with no `wf_revoke`.

## 10. Alternatives considered

- **One store holding both the `NodeRecord` and the list.** Design 03 §3.1.1
  (Accepted) rules this out. It would also change the `NodeRecord` format,
  which images old and new read (design 22), and make every revocation save
  rewrite the identity.
- **The revocation store at the bottom of the image's flash, or between ACTIVE
  and DFU.** That splits design 31's slots, or fixes the image's origin to a
  higher address on every board. Keeping both stores at the top costs nothing.
- **A larger shared store region carved into sub-stores in Rust.** That is one
  `memory.x` region but two offsets in code, so the gate could not check the
  sub-stores. Two named regions keep the gate exact.

## 11. Key file map

- `libs/wayfinder-memory-layout/src/lib.rs`: `Part`, `check`, `build_script`.
- `bins/wayfinder-*/memory.x` and `build.rs`: the layouts and the gate call.
- `bins/wayfinder-esp32/partitions.csv`, `src/identity.rs`: the partition and
  its by-label lookup.
- `libs/wayfinder-nrf/src/`: `node::run`, where the nRF boards bring up their
  stores.
- `libs/wayfinder-embedded-driver/src/revocations.rs`: `BoardRevocations`,
  unchanged.
- `docs/design/03-revocation-durability.md` §3.1: the rules this places on
  flash.
- `docs/design/31-firmware-update.md` §3.6: the tables §5 updates.
