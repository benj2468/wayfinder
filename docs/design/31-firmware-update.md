# 31: Updating a board's firmware over the management API

**Status:** Proposed. Not yet scheduled. Intended as the first backlog item for
the firmware-engineer role once that role is running.

**Scope:**

- **New:** a `no_std` crate `libs/wayfinder-fwupdate`. It holds the
  manifest format, the staging state machine and the signature check.
- **Changed:**
  - `libs/wayfinder-protos`: four request kinds and one table entry each.
  - `libs/wayfinder-embedded-driver`: the management arm answers them.
  - `libs/wayfinder-nrf`: the bootloader handshake, probation, and
    fault-handler behaviour while on probation.
  - `bins/wayfinder-nrf52840` and `bins/wayfinder-nrf52840-dongle`: a
    bootloader binary and a new `memory.x` layout.
  - `bins/wayfinder-esp32`: `partitions.csv` becomes an OTA layout.
  - `bins/wayfinder-ctl`: `firmware sign|push|status`.
  - `libs/wayfinder-hil`: a revert test.
- **Not touched:**
  - The routing core and the mesh wire format. Nothing a node sends to
    another node changes.
  - `wayfinder-tap` and every host deployment. A host updates through
    Nix or the `.deb`, and answers the new requests with "unsupported".
  - The STM32F411 and STM32WL55 boards (§3.6).

## 1. Motivation

Every board is reflashed today by a person standing next to it:

- the DK and both STM32 boards through a debug probe;
- the dongle through Nordic's USB DFU and `nrfutil`;
- the ESP32 through `espflash` on its ROM serial bootloader.

That works on a desk and stops working the moment a board is deployed: on a
mast, in a box, or behind a host that only exposes its USB management port.

Each of those is a full erase with no way back. A bad image is discovered
after the old one is gone. On a board with no probe attached, a bad image that
faults at boot is recovered only by getting hands on it again. On the dongle
that also means pressing a recessed reset button.

What we want is the standard dual-bank scheme:

1. The running image receives the new one into a second region while it keeps
   routing.
2. It checks the new image is authentic and meant for this board.
3. It reboots into the new image.
4. The new image must prove itself healthy, or the board returns to the old
   one on its own.

## 2. Goals and non-goals

**Goals:**

- Stage, verify and activate a new image over the **existing management
  API**, on any transport a board already serves it on (USB CDC-ACM on the
  nRF boards, UART0 on the ESP32). This follows the root `CLAUDE.md` rule that
  nodes are reached over RPC, never through their filesystem.
- **Automatic rollback.** An image that hangs, faults or resets before
  confirming itself is replaced by the previous image without operator action.
- **Authenticity.** A node activates only an image signed by the firmware
  signing key, built for its board, and not older than its anti-rollback
  floor.
- **Resumable transfer.** A dropped connection resumes from the last byte
  staged, rather than restarting from zero.
- **Identity survives.** The durable store (`NodeRecord`, design 22) is
  outside both slots, so seed, certificate and trust anchor carry across an
  update and across a rollback.
- First boards: the **nRF52840 DK, the nRF52840 dongle and the ESP32**.

**Non-goals:**

- **Delivery across the mesh.** Today's management API is a point-to-point
  connection to one node. A 340 KB image over LoRa's ~164-byte fragments under
  a duty cycle is hours per node, and needs its own design: multicast
  dissemination, rate control, per-node progress. The RPCs here are built so
  that a later design can drive them remotely without changing them (§3.3).
  They do not attempt it.
- **Fleet rollout policy.** Canarying and staged percentages belong to the
  operator's tooling, not the node.
- **Updating the bootloader in the field.** The bootloader is the one thing
  that cannot roll itself back, so it is written only by the existing physical
  paths (probe, Nordic DFU, `espflash`).
- **Host nodes.**
- **Encrypting images.** As with the mesh (`wayfinder-auth`), the goal is
  authenticity, not secrecy. The firmware is built from this public repo.

## 3. Design

### 3.1 The bootloaders: reuse, don't write

- **nRF52840 (both boards): `embassy-boot-nrf`.** It owns three flash
  regions:
  - `ACTIVE`: the running image.
  - `DFU`: the staging slot. It must be at least one erase page larger than
    `ACTIVE`, the scratch space for a power-fail-safe swap.
  - `STATE`: one page, holding the swap state machine.

  The application side is `embassy_boot::FirmwareUpdater`:
  - `write_firmware(offset, bytes)` stages bytes into `DFU`;
  - `mark_updated()` arms a swap for the next reset;
  - `mark_booted()` confirms the running image.

  On reset after `mark_updated`, the bootloader swaps `ACTIVE` and `DFU` page
  by page. If the next reset arrives before `mark_booted`, it swaps them back.
  It is Rust and embassy-native, and fits the HAL already used here.
- **ESP32: the ESP-IDF second-stage bootloader** already on the part. It
  selects between `ota_0` and `ota_1` from the `otadata` partition. With app
  rollback enabled, a newly selected image boots in a "pending verify"
  state. If it resets without being marked valid, it is marked aborted and the
  previous slot boots. The application side is `esp-bootloader-esp-idf`'s OTA
  support (already a dependency at 0.5): read and write `otadata`, find the
  next slot, set the image state.

The two differ in mechanism (swap vs. select), not in the contract the rest of
this design needs:

> stage → arm → reset → run on probation → confirm, or revert on the next reset.

`wayfinder-fwupdate` defines that contract as a trait (§3.4). Each board
implements it over its own bootloader.

### 3.2 The image and its manifest

What is pushed is a raw application binary plus a detached **manifest**:

```
FirmwareManifest {
  format: u8 = 1,
  board: BoardId,             // u32 the integrating firmware chooses per board
  image_len: u32,             // bytes of the binary that follows
  image_sha512: [u8; 64],
  build: BuildId,             // design 23's identity, for display and audit (below)
  security_version: u32,      // anti-rollback floor (§3.5); not the git sha
  signature: [u8; 64],        // Ed25519 over every field above, in order
}
```

- **The operator carries one file, a `.wffw` bundle**: `b"WFFW"`, a version
  byte (`1`), the manifest's length as a little-endian `u32`, the manifest,
  then the image. It is host-side only (`wayfinder_client::firmware`) and
  exists so the operator never pairs them by hand. The wire is
  unchanged: tools split the bundle and send `Begin` with the manifest, then
  chunks, then `Finish`, because the node verifies the small manifest before
  erasing anything and cannot hold an image in RAM. `firmware sign
  --manifest-only` and `push --manifest --image` keep the two-file form.
- **`build` is a `BuildId`, not design 23's `BuildInfo`.** The only
  `BuildInfo` is the prost message, which allocates, so the crate carries a
  `heapless` twin: `version` (at most 64 bytes), `commit` (at most 40, a full
  hex SHA-1) and `dirty`. Design 23's `source` is left out on purpose: it
  says how far to trust a *self-reported* identity, and a signed one needs no
  such hedge. Both bounds and the field set are inside the signature, so
  changing any of them is a `format` bump.
- **The signed bytes, `format = 1`:** the ASCII domain tag
  `wayfinder firmware manifest`, then every field but the signature in the
  order above. Integers are little-endian (`board` included), `dirty` is one
  byte (0 or 1), and the two strings are each prefixed by a one-byte length,
  so no two manifests encode to the same bytes. At most 211 bytes.
- **The board is inside the signature.** Pushing the DK image to a dongle
  would boot code linked for `0x0` on a part whose application lives at
  `0x8000`, or worse. That is the most likely operator mistake, and it is
  refused before a byte is staged.
- **The integrating firmware owns the board ids, not `wayfinder-fwupdate`.**
  `BoardId` is an opaque `u32`. Each board binary declares its own constant,
  and the signing tool stamps the same number into the manifest. The crate
  only compares the two. A closed enum in the library would make every new
  board, including one in someone else's firmware, an edit to a shared
  crate. Ids have to be distinct only among the boards that trust one
  firmware signing key.
- **SHA-512, not SHA-256,** because `sha2`'s SHA-512 is already linked into
  every board image as Ed25519's hash (the size-optimised one the board
  `Cargo.toml`s pick). A second hash would be new flash for no reason.
- **The signature covers the manifest, and the manifest covers the image by
  digest.** The node can then check the signature *first*, at `Begin`, before
  any flash is erased. The digest is checked at `Finish`. Embassy's own
  `verify_and_mark_updated` signs the firmware digest alone. We do our own
  check and then call `mark_updated`, so the nRF and ESP32 share one format.
- Encoded as a protobuf message (`wayfinder.v1alpha.FirmwareManifest`), so the
  CLI and the node share one codec. The signature is over a canonical byte
  string built from the fields, not over the protobuf encoding, so it does not
  depend on field order or prost's encoding choices.

### 3.3 The RPCs

Four request kinds, each one entry in `rpc_table!`:

| kind | facet | audit | access | what it does |
|---|---|---|---|---|
| `BeginFirmwareUpdate{manifest}` | new `Device` | Mutation | Admin, SelfKey | Checks the signature, board and `security_version`. Records the manifest and resets the staged length to 0. Erases nothing yet. Idempotent for the same manifest: it returns the current staged length, which is the resume path. |
| `WriteFirmwareChunk{offset, bytes}` | `Device` | **Query** (see below) | Admin, SelfKey | Requires `offset == staged_len`. A re-send of the last chunk (`offset + len == staged_len`, same bytes) is accepted as a no-op. Erases pages lazily as the write reaches them. Returns the new `staged_len`. |
| `FinishFirmwareUpdate{}` | `Device` | Mutation | Admin, SelfKey | Requires `staged_len == image_len`. Reads `DFU` back and checks the SHA-512. On a match it arms the bootloader and replies **before** resetting (§3.7). |
| `GetFirmwareStatus{}` | `Device` | Query | Admin, SelfKey, Viewer | Returns the running image's `BuildInfo` and confirm state (`Confirmed`/`Probation`), any staged manifest with its `staged_len`, and the outcome of the last attempt (`None`/`Activated`/`Reverted`/`Rejected{reason}`). |

- **A new `RequestFacet::Device`**, rather than `RouterWrite`. The requests
  touch neither router state nor the CA. On a host there is no answer, so the
  host shell replies "unsupported". On a board, the management arm in
  `wayfinder-embedded-driver` hands them to a board-supplied
  `&'static mut dyn FirmwareService` (`wayfinder-fwupdate`'s `proto`
  feature, set with `Driver::set_firmware`), the way it already hands
  `NodeRecord` writes to the board's store. This keeps the routing core free
  of flash. *As built (#317):* the driver holds a `FirmwareService`, not a
  `FirmwareSlot`, because `FirmwareSlot` has an associated `Error` type and
  so is not object-safe, and because the wire half (manifest decoding,
  outcome bookkeeping, the status reply) is then host-tested once in
  `ManagedUpdater` instead of in every board. The service also reports
  `restart_requested()`, which the driver turns into the reset 500 ms after
  the `Finish` reply (§3.7 step 1).
- **Chunks are 2 KiB of payload.** `MAX_FRAME_LEN` is 4 KiB, which leaves room
  for the envelope. That matches the batch budget the `GetLogs` OOM fix
  settled on for the dongle's 32 KiB heap. A 340 KB image is about 170 round
  trips: seconds over USB CDC, under a minute over a 115200-baud UART.
- **`WriteFirmwareChunk` is audited as a Query** so that 170 log records per
  update do not flood the ring. `Begin` and `Finish` carry the audit record.
- **Strict in-order offsets, not a sparse bitmap.** The only transport is one
  connection carrying one request at a time, so out-of-order arrival cannot
  happen. Resume is just "ask `Begin` again, continue from `staged_len`".
  A future mesh-delivery design that needs sparse writes can add a request
  kind. It does not need these to change.
- **Access is `Admin, SelfKey`**, the same as `SetAuth`. See §5 for why that
  is not the real gate on a board.

### 3.4 `libs/wayfinder-fwupdate`

A `no_std`, allocation-free crate holding everything that is not a flash
driver:

```rust
/// One board's staging slot and bootloader handshake.
pub trait FirmwareSlot {
    type Error;
    /// Bytes the slot can hold; `image_len` above this is refused at `Begin`.
    fn capacity(&self) -> u32;
    fn erase_size(&self) -> u32;
    /// Erase `len` bytes from `offset`, both multiples of `erase_size`, except
    /// that the last erase may end at `capacity` instead.
    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error>;
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error>;
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), Self::Error>;
    /// Arm the bootloader to try the staged image on the next reset.
    fn arm(&mut self) -> Result<(), Self::Error>;
    /// Confirm the running image, ending probation.
    fn confirm(&mut self) -> Result<(), Self::Error>;
    fn running_state(&mut self) -> Result<RunningState, Self::Error>;
}

pub struct Updater<S: FirmwareSlot> { /* manifest, staged_len, erased_up_to */ }
```

- `erase` is on the trait because the lazy erase and its high-water mark
  belong to the `Updater`, and it cannot erase through a trait with no verb
  for it. The `Updater` erases each page once per session, except a page a
  failed write touched, which is erased again when the transfer resumes.
- `Updater` holds the state machine (`Idle → Staging{manifest, staged_len} →
  Armed`) and all of the checks: signature, board, security version, capacity,
  offset accounting, lazy erase, and the streamed digest at `Finish`.
- It is host-testable against an in-memory `FirmwareSlot` with a
  configurable erase size and injected write failures. This is where the
  test-first work goes (§9).
- Both first boards stage into a plain range of their own NOR flash, so the
  flash half of `FirmwareSlot` is written once, in this crate, as
  `FlashSlot<F: NorFlash, H: Handshake<F>>`. It holds a chunk's trailing
  partial word in RAM until the next chunk completes it or `arm` flushes it
  padded with `0xFF`, because `NorFlash` writes whole words only and a word
  is written once per erase (the one exception, a failed flush retried by
  `Finish`, is documented on `flush_tail`).
- The board implementations (`EmbassyBootSlot`, `EspOtaSlot`) implement
  `Handshake<F>` (`arm`, `confirm`, `running_state`) rather than
  `FirmwareSlot`, and live in their board-support crates. Each handshake
  method borrows the slot's flash (`&mut F`), because the bootloader's state
  (`embassy-boot`'s `STATE` page, the ESP32's `otadata`) is in the same flash
  behind the same driver. Their behaviour beyond the trait is covered by
  HIL (§7).
- The staged manifest is held in RAM only. A reset mid-transfer loses the
  staging session, and the operator calls `Begin` again. The bytes already
  in `DFU` are not trusted across a reset: `staged_len` restarts at 0. Trusting
  them would mean persisting a high-water mark, and re-sending 340 KB over USB
  costs seconds.

### 3.5 Trust: a firmware signing key, not the mesh root

- The verifying key is a **build-time constant** baked into the image, the
  same way design 23 bakes `BuildInfo`. It is injected by the build
  environment and has a dev-key default, so a local build can update a local
  board.
- **It is deliberately separate from the mesh trust anchor:**
  - A mesh root is per deployment, and a board can be moved to another mesh
    at runtime over `SetAuth`. A code-signing key tied to whichever mesh a
    board happens to be in would make "who can run code on this board"
    change with an RPC.
  - The cloud CA (`nix/machines/wayfinder-ca`) holds its mesh root online.
    Compromising it should not also hand out arbitrary code execution on
    every board.
- **Rotation rides an update.** Image *N* (signed by the old key) carries the
  new key's public half. Image *N+1* is signed by the new key. Nothing else is
  needed, because the key lives in the image, not in the store.
- **`security_version`** is a monotonic counter bumped by hand when a release
  fixes something a downgrade would reintroduce. It is not the git sha.
  `Begin` refuses a manifest whose `security_version` is below the running
  image's own constant. Equal is allowed, so an ordinary rollback between two
  builds at the same level still works. This does not need a persistent
  floor: the floor is whatever the running image was built with.

### 3.6 Per-board layout

Layout numbers below assume a 24 KiB bootloader. The implementer measures the
real one and recomputes. The current images are about 340 KB on the nRF
(`project_embedded_footprint` numbers, `--release`) and well under 1 MB on the
ESP32.

**nRF52840 DK** (1 MiB, 4 KiB pages):

| region | range | size |
|---|---|---|
| bootloader | `0x00000..0x06000` | 24 KiB |
| STATE | `0x06000..0x07000` | 4 KiB |
| ACTIVE | `0x07000..0x81000` | 488 KiB |
| DFU | `0x81000..0xFC000` | 492 KiB |
| revocation store (design 40) | `0xFC000..0xFE000` | 8 KiB |
| durable store (unchanged) | `0xFE000..0x100000` | 8 KiB |

**The DK's bootloader as built** (`bins/wayfinder-nrf52840-boot`, #256).
Three decisions are made there, and the dongle's bootloader inherits the
first two:

- **Size.** `embassy-boot-nrf` 0.11 (`embassy-boot` 0.7), the release on the
  application's `embassy-nrf` 0.10 line, measures **3,512 B** of flash at
  `--release` (`.vector_table + .text + .rodata`) and 4 B of `.bss`. The
  24 KiB allowance above is **kept** anyway. The bootloader is the one piece
  no update can replace, so its slack is worth more than the 8 KiB per slot a
  smaller allowance would buy, and shrinking the allowance later moves
  ACTIVE's origin, which is a cable reflash of every board.
- **RAM.** The bootloader links into only the **bottom 16 KiB** of RAM. The
  application keeps its fault guard and fault record in `.uninit`, which
  `flip-link` places at the top of RAM, and every reset passes through the
  bootloader: one linked over all of RAM would put its stack there and erase
  the record of the fault that caused the reset, and the consecutive-fault
  count that stops a deterministic fault from reboot-looping. The bottom of
  RAM is the application's stack, which it never expects to find intact. The
  generated script comes from `wayfinder_memory_layout::bootloader_script`.
- **No watchdog yet.** §3.7 step 4 has the bootloader start the nRF `WDT`. It
  cannot be stopped once started and today's application feeds none, so it
  goes in with probation and feeding, as one change. Until that change lands
  **this bootloader must not go onto a board that leaves the bench**: adding
  the watchdog later means a probe reflash of the bootloader, which no update
  can do for it.

**The DK on the layout.** The DK's `memory.x` is the table above (less the
revocation store, not yet accepted), and the bootloader's `build.rs` reads that
file rather than a copy, so the two images cannot disagree on it. A DK is
flashed with `just flash-nrf52840`, which writes the bootloader and then the
application; after that the application reflashes alone. `just hil-fresh`
erases the chip, so it writes both. An erased STATE page reads as "boot
ACTIVE", so a freshly flashed DK needs no state written. The recipes and the
rig (`Board::flash_all`) blank that page before the application, or an update
that was not confirmed would put the old image back over it (wf-xa8y).

**nRF52840 dongle.** The Nordic MBR (`0x0..0x1000`) and Open Bootloader (top
128 KiB) both stay; §8 explains why. The Open Bootloader jumps to `0x1000`,
so that is where `embassy-boot` goes:

| region | range | size |
|---|---|---|
| Nordic MBR (unchanged) | `0x00000..0x01000` | 4 KiB |
| embassy-boot | `0x01000..0x07000` | 24 KiB |
| STATE | `0x07000..0x08000` | 4 KiB |
| ACTIVE | `0x08000..0x71000` | 420 KiB |
| DFU | `0x71000..0xDC000` | 428 KiB |
| revocation store (design 40) | `0xDC000..0xDE000` | 8 KiB |
| durable store (unchanged) | `0xDE000..0xE0000` | 8 KiB |
| Nordic bootloader (unchanged) | `0xE0000..0x100000` | 128 KiB |

About 93 KiB of headroom over the dongle's 334,692-byte `--release` image (design 40 §5). DFU is one page
larger than `embassy-boot` needs, because 848 KiB does not split into whole
pages any other way. The dongle goes last of the three because of two sharp
edges. The first is solved. The second is not yet, and it blocks this layout.

**Interrupt forwarding: solved by `embassy-boot` itself.** The dongle's
`memory.x` explains that the MBR's vector table at `0` trampolines every IRQ
to a forwarding address held in RAM[0..8]. The Open Bootloader points that
address at `0x1000`. An application at `0x8000` behind that trampoline would
take a HardFault on its first interrupt. But the trampoline is in play only
while `VTOR` is `0`. `embassy-boot-nrf` 0.11's `BootLoader::load`, built
without its `softdevice` feature (as the DK's bootloader is), writes
`VTOR = start` and then jumps (`src/lib.rs:48-52`). So the application's
interrupts go straight to its own table at `0x8000`, and the MBR's forwarding
address is never read. Neither side issues
`SD_MBR_COMMAND_IRQ_FORWARD_ADDRESS_SET`. The bootloader itself takes no
interrupts (as on the DK, `DefaultHandler` resets).

Both images still keep RAM[0..8] untouched: the application's `RAM` origin
stays `0x2000_0008`, and the bootloader's 16 KiB comes from that origin, not
from `0x2000_0000`. The Open Bootloader leans on that word whenever it runs
again, and keeping it costs 8 bytes.

**The Open Bootloader's application CRC: blocks this layout today.** On each
reset the Open Bootloader runs before `embassy-boot`. It checks the
application it installed, bank 0 (`0x1000` up to the image size it recorded),
against the CRC it stored in its settings page at DFU time. If the CRC does
not match, it stays in DFU mode and never jumps. The check is skipped only on
a wake from System OFF. `runner.sh` asks for that check: its `pkg generate`
passes no `--app-boot-validation`, and nrfutil-nrf5sdk-tools 1.1.0 (the
devShell's) then writes `VALIDATE_GENERATED_CRC`. Measured: field 10 of
the init packet decodes to `boot_validation { type: 1 }`, and passing
`--app-boot-validation NO_VALIDATION` turns it into `type: 0`.

Under this layout, bank 0 is the merged image: `embassy-boot`, STATE and
ACTIVE. Every update rewrites STATE and ACTIVE. So the first swap leaves a CRC
mismatch, and the next reset parks the dongle in the Open Bootloader with the
new image unbooted. So does a reset partway through a swap: the Open
Bootloader refuses before `embassy-boot` can resume it. A probe-less board
then needs someone holding a USB cable, which is the failure this design
exists to remove.

There are three ways out:

- **A. Package with `--app-boot-validation NO_VALIDATION`.** This is a
  one-flag change to `runner.sh`. It works only if the dongle's Open
  Bootloader reads the boot-validation setting, which needs settings version 2
  (nRF5 SDK 15.3 or later). An older one ignores field 10 and checks the CRC
  anyway. Which build the rig's dongles carry is not known from here, so this
  needs the HIL step in §7.
- **B. Rewrite the Open Bootloader's settings page from the application**
  after a confirmed swap, with a fresh CRC and size. Rejected. That page lies
  inside the 128 KiB that `libs/wayfinder-memory-layout` reserves for the Open
  Bootloader, and it carries its own CRC and a backup copy. A wrong write
  there corrupts the dongle's only probe-free recovery path, the one thing on
  this board that must never break.
- **C. Drop the Open Bootloader** (§8). It is rejected there, and if A fails
  it is the only option left. That would be Ben's call, made with the HIL
  result in hand.

**Recommendation: A, gated on the HIL step.** The step is cheap.

**If the step shows a version-1 Open Bootloader, keep the dongle single-slot**
(updated over USB DFU only, as today) rather than take C. C buys OTA on one
board by removing that board's only probe-free recovery path, and §8 rejects
it for that reason. A single-slot dongle loses OTA but keeps a recovery path
that cannot brick, and it costs no new code: the dongle stays exactly as it
is, and the DK and ESP32 halves of F.3 go ahead without it. Ben confirms this
fallback; it is not an open question.

The Nordic DFU path still writes at `0x1000`. It therefore becomes the way to
write a merged bootloader+application image, which keeps it as the probe-free
recovery path.

**ESP32** (4 MiB). The `factory` partition becomes two OTA slots plus
`otadata`. `nvs` shrinks to make room below `0x10000`. Nothing reads it: this
firmware uses no ESP-IDF NVS.

```
nvs,       data, nvs,       0x9000,   0x4000,
otadata,   data, ota,       0xd000,   0x2000,
phy_init,  data, phy,       0xf000,   0x1000,
ota_0,     app,  ota_0,     0x10000,  0x1F0000,
ota_1,     app,  ota_1,     0x200000, 0x1F0000,
wayfinder, data, undefined, 0x3F0000, 0x8000,
wf_revoke, data, undefined, 0x3F8000, 0x8000,
```

`wf_revoke` is the revocation store (design 40 §3.4). The `wayfinder` store keeps its offset, so `identity.rs` (which finds it by
label) and the board's identity are unaffected. **Changing the partition table
is itself a one-time `espflash` reflash.** No OTA can move the table it is
staged by. Rollback also needs a second-stage bootloader built with app
rollback enabled (§9).

**Deferred boards:**

- **STM32F411.** Sectors are 4×16 KiB, 1×64 KiB, 3×128 KiB, and
  `embassy-boot` sizes its page as the largest erase unit in a partition. A
  ~196 KB image needs a 256 KiB ACTIVE (two 128 KiB sectors). DFU must then be
  384 KiB, which is 640 KiB against a 512 KiB part. It also has no management
  port to deliver an image over. It needs either a different swap strategy or
  an external SPI flash for DFU.
- **STM32WL55.** Design 28 puts the relay image at 219 KB against 252 KiB of
  application flash, so a second slot does not exist. External flash on a
  carrier board would be the route, and it has no management port yet either.

### 3.7 Activation, probation and confirmation

1. **`Finish` replies, then resets.** It arms the slot, sends the success
   response, then schedules `SCB::sys_reset()` (ESP32: `software_reset()`)
   after a short delay, about 500 ms. That gives the reply time to drain out
   of the USB/UART FIFO. The client otherwise sees a dropped connection
   where it expected an answer.
2. **The new image boots on probation.** `running_state()` reports
   `Probation`.
3. **It confirms itself when healthy**, defined as all of:
   - the driver loop has run for `PROBATION_SECS` (default 60 s);
   - the OGM timer has fired at least once on every configured interface;
   - the durable store decoded (identity is the thing that must not
     regress);
   - no fault has been recorded this boot.

   It does **not** require a management client to connect. An unattended node
   may never see one, and making confirmation depend on it would revert every
   update to a board nobody is watching. The check lives in the shared
   bring-up (`wayfinder-nrf::node::run`, the ESP32's `main.rs`), next to the
   existing `fault::mark_boot_healthy()`, which is the same kind of
   "this boot made it" signal.
4. **A hang must reset, or it is never reverted.**
   - The hardware watchdog (nRF `WDT`, ESP32 RTC WDT) is started before
     the application runs and fed from the driver loop.
   - On the nRF the WDT cannot be stopped once started, so it stays on after
     confirmation too. That is a permanent behaviour change for those boards,
     and it is the right one: a hung relay should reboot whether or not it
     was just updated.
5. **The fault handler must reset, not halt, while on probation.**
   `wayfinder-nrf::fault` halts after `MAX_CONSECUTIVE_FAULTS` (3), so a
   deterministic boot fault cannot reboot-loop. During probation that halt
   would strand the board on the bad image forever. A probation fault must
   reset so the bootloader reverts it. The halt backstop still applies to a
   confirmed image.
6. **Detecting a revert.** After a revert the running image is the old one,
   and it should say so. The state that `arm()` writes (embassy-boot's STATE
   page; ESP32 `otadata`) is readable after a revert. `running_state()`
   reports it as `Reverted{attempted: BuildInfo}`, and the node raises a
   `FirmwareReverted` alarm (design 10) so `GetAlarms` shows it without
   anyone calling `GetFirmwareStatus`.

## 4. Correctness and edge cases

- **Power loss mid-transfer.** Only `DFU` was being written, and `ACTIVE` is
  untouched. The staging session is lost (RAM), and `Begin` starts over.
- **Power loss mid-swap (nRF).** This is what embassy-boot's extra DFU page
  and the STATE page exist for: the swap resumes on the next boot. Not our
  logic to prove. HIL should still pull power during one swap (§7).
- **Power loss between arm and reset.** The next boot, whenever it comes,
  tries the new image. Same outcome as the planned reset.
- **Any reset during probation reverts.** The bootloader knows only that the
  trial never confirmed, not why. A power cut, a brownout or an operator's
  reboot inside `PROBATION_SECS` reverts a healthy image exactly as a hang
  does. That fails safe (the node returns to the image it already trusted,
  and the operator pushes again), but on a node with marginal power an update
  can revert without having failed. So `Reverted{attempted}` also carries
  the **reset reason** the reverted image reads at boot (nRF `RESETREAS`,
  ESP32 `reset_reason()`): power-on or brownout says "retry", watchdog or
  lockup says "the image is bad". An automatic retry is not offered:
  neither embassy-boot nor ESP-IDF rollback counts attempts, and a retry
  policy would have to live in the bootloader, the one image no update can
  fix.
- **`Finish` reply lost.** The client reconnects and calls
  `GetFirmwareStatus`. It then sees either the new `BuildInfo` on
  probation or the old one with `Activated` pending. It never needs to guess.
- **Concurrent sessions, and a different manifest mid-transfer.** There is
  one management connection per board, so two sessions cannot interleave
  today, and the `Updater` has no notion of a connection to tell two apart.
  The rule is: **a `Begin` with the same manifest resumes; a `Begin` with a
  different manifest that passes every check replaces the session and
  restarts from 0; a refused `Begin` leaves the open session alone.**
  - *Cost.* Manifests are not secret, and a board's port is unauthenticated
    (§5). Anyone who can reach it can replay an older, validly signed
    manifest for the same board at the running `security_version`, and reset
    an operator's transfer to 0. That is a nuisance, not an escalation: what
    they can stage is still only a signed image for this board at or above
    its floor, and it arms only if the bytes match the signed digest.
  - *Why it is accepted.* The signature is the gate on what can be staged,
    and a replay costs the operator a re-send: seconds over USB, under a
    minute over a UART. The alternative, refusing a different manifest while
    `Staging`, would wedge a board until reset after an operator starts the
    wrong build, since nothing else ends a session.
  - *Options for Ben* (implemented: A).
    **A.** Replace on any accepted different manifest (above). *Recommended.*
    **B.** Refuse a different manifest while `Staging` and add an
    `AbandonFirmwareUpdate` request kind. Closes the replay reset, at a fifth
    RPC and an operator step after every mistaken `Begin`; on an
    unauthenticated port an attacker can send `Abandon` too, so it buys
    nothing against the attacker in §5.
    **C.** Refuse while `Staging` until the session has seen no chunk for a
    timeout. Needs a clock in the `Updater`; same replay cost after the
    timeout.
- **Durable state across versions.** `NodeRecord` carries a version byte and
  design 22 §6 already treats migration explicitly. The new rule is: **an
  image on probation must not write a `NodeRecord` in a format its
  predecessor cannot read.** Otherwise a revert boots the old image into a
  store it calls corrupt and mints a fresh seed, changing the board's mesh
  address. A new image either writes the old format until it confirms, or
  the migration ships one release after a reader for it.
- **Flash writes stall the loop.** An nRF page erase blocks for tens of
  milliseconds. Erases happen lazily, one page per chunk that crosses into
  it, so the stall is bounded per request. It is paid only while an operator
  is pushing an image. That is acceptable for a management operation, and is
  the same trade `FlashStore` already makes.

## 5. Security

- **The signature is the gate, not the access tier.** The boards' USB/UART
  management port is unauthenticated by decision (design 21 §7.1), so on a
  board anyone who can open the port can call `Begin`. Activating anything
  still requires the firmware key's signature.
- **Honest threat model:**
  - This defends against a remote path (the future mesh delivery, or a
    compromised host fronting a board's port) and against operator mistakes
    (wrong board, stale build).
  - It does **not** defend against someone holding the board. The dongle's
    Nordic Open Bootloader accepts unsigned images over USB, and the DK and
    STM32s take anything over SWD.
  - Closing the physical path means APPROTECT and a signed Nordic bootloader,
    which is a separate decision with recovery costs. Not proposed here.
- **Signature before erase.** A forged or wrong-board manifest is refused
  before any flash is touched, so junk `Begin`s cannot be used to wear the
  `DFU` slot.
- **The signing key never touches a node or the CA.** It is used by
  `wayfinderctl firmware sign` on the operator's side, which is an
  operator-side file and therefore fine under the RPC rule. In CI it lives
  in the same secret store as the R2 cache credentials.
- **Wire touch.** This adds protobuf messages, so per the agent-loop rules a
  PR implementing it needs Ben's sign-off regardless of author.

## 6. Observability

- **`GetFirmwareStatus`**, viewer-readable: the running build, confirm state,
  staging progress and last outcome. A dashboard can draw a progress bar from
  `staged_len / image_len`.
- **`FirmwareReverted` alarm**, raised once per revert, latched until the
  next successful confirm.
- **Logs:**
  - `info!` at `Begin` (manifest build and board), `Finish` (arming), boot
    on probation, and confirm or revert;
  - `trace!` per chunk with `offset` and `len` only, never bytes;
  - `warn!` when a manifest is rejected, with the reason.
- **TUI and web:** a firmware line on the Overview tab beside `BuildInfo` is
  enough for a first cut. Use the `add-metric` skill path.

## 7. Testing

- **`wayfinder-fwupdate` unit tests** (host, against an in-memory slot),
  written first:
  - rejects a bad signature, the wrong board, a lower `security_version`, and
    an oversize image, each before any write;
  - accepts an equal `security_version`;
  - out-of-order offsets are refused, and a re-sent last chunk is a no-op;
  - erases happen lazily and each page exactly once;
  - a digest mismatch at `Finish` does not arm;
  - a `Begin` with the same manifest resumes, and a different one while
    staging is refused;
  - an injected write error leaves the state recoverable;
  - capacity edge cases: an image exactly at capacity, and one byte over.
- **`wayfinder-server` / `wayfinder-protos`:** the new kinds appear in
  `every_request_kind` and the authorization sweep, and the host answers
  "unsupported".
- **`wayfinder-ctl`:** `firmware sign` / `push` against a mock provider. This
  includes resume after a dropped connection mid-push.
- **HIL (`libs/wayfinder-hil`, `#[ignore]`d):**
  - Push a good image, then assert the new `BuildInfo` reaches `Confirmed`.
  - Push an image built with a `fw-test-never-confirm` feature, then assert
    that after the next reset the old `BuildInfo` is back, `GetFirmwareStatus`
    says `Reverted`, and `GetAlarms` carries `FirmwareReverted`.
  - Push one built with `fw-test-fault-on-boot` to exercise probation-reset
    rather than halt.
  - The identity (`GetOwnCert`, MAC) is unchanged across all three.
  - **Dongle only, and first:** does the Open Bootloader honour
    `NO_VALIDATION` (§3.6)? Build the dongle application with a
    `fw-test-dirty-bank0` feature. On boot it reads one word in a page
    reserved at the end of its own image. If the word is still clean (as the
    DFU wrote it), it rewrites it, so bank 0 no longer matches the CRC taken
    at DFU time, then waits 10 s and issues `SCB::sys_reset()`, the
    `SYSRESETREQ` §3.7's activation issues. If the word is already dirty, it
    does neither. The dirtied word is the latch: only a DFU makes it clean
    again, so the self-reset fires on exactly the first boot after each DFU
    and cannot loop. It deliberately does not key on `RESETREAS`, which is
    cumulative until written or power-cycled: the Open Bootloader ends a DFU
    with a system reset and then jumps to the image, so that first boot may
    already show `SREQ`, and a guard on it would suppress the one reset the
    step needs. Each DFU therefore sees exactly one `SYSRESETREQ` and then
    one power cycle, in that order; after the power cycle the word is
    already dirty, so the image does not reset itself again.

    **Never reset it by pin.** On the PCA10059 a pin reset is how DFU mode is
    entered, whatever the CRC says, so a pin reset would park control and
    test alike and read as a false "version 1". The two resets used are the
    ones the field sees, and neither is a wake from System OFF, so the CRC
    check runs on both:
    - the image's own `SYSRESETREQ`, above;
    - a power cycle of the dongle's hub port (`Board::power_cycle()`, design
      43 §4.2).

    Run two DFUs:
    - **Control:** the default package (`VALIDATE_GENERATED_CRC`). Enter DFU
      mode by hand for this one: hold the button until LD2 pulses red. After
      the DFU the image boots once, enumerating as the management port, then
      resets itself. It must come back as the Open Bootloader's DFU device,
      not as the management port. Then power-cycle the port, and it must
      still be the DFU device. If it boots at either reset, the bootloader
      checks no CRC and the test proves nothing. Here `Board::power_cycle()`
      returns an error, because it waits for `GetNodeInfo` and the
      management port does not come back; that error is the expected
      outcome, and "came back as the DFU device" is read from USB
      enumeration (Nordic's DFU VID:PID), not from the harness.
    - **Test:** the same image packaged with
      `--app-boot-validation NO_VALIDATION`. The control left the dongle
      parked in DFU mode, so this DFU needs no button. After its
      self-reset, and again after a power cycle, the management port must
      come back.

    Control parks and test boots, at both resets: option A holds. Both park:
    the bootloader is version 1, and the dongle stays single-slot (§3.6).
    Any other mix (one reset parks and the other does not) is not a result:
    report it and stop, since neither option is then safe to build on.
- **No board needed for layout bugs.** Following `just stack-budget`'s
  example, a check that reads each board's `memory.x` and bootloader ELF and
  fails if ACTIVE, DFU, STATE and the durable store overlap or violate
  embassy-boot's "DFU ≥ ACTIVE + one page" rule. Every number in §3.6 is
  then checked rather than remembered.

## 8. Alternatives considered

- **MCUboot.** Mature, and widely deployed on nRF. Rejected for now because
  it is C, which means a C toolchain and `imgtool`'s own signing format in the
  devShell, and gives a second image format beside the ESP32's. Worth
  revisiting if embassy-boot's swap ever proves unreliable on HIL.
- **Nordic's Secure DFU / nRF5 SDK bootloader.** Nordic-only, built around a
  SoftDevice these boards no longer link, and does nothing for the ESP32.
- **Dropping the dongle's Nordic bootloader and MBR.** This frees 132 KiB and
  makes the layout match the DK. But it leaves SWD as the only recovery path
  on a board chosen precisely for having no probe. Rejected while USB DFU is
  the dongle's only way back.
- **Single slot, staged through RAM.** The image (~340 KB) is larger than the
  nRF's 256 KiB of RAM, and there is no way back if the write fails.
- **Signing with the mesh root.** Rejected in §3.5.
- **Persisting staging progress across resets.** It saves a re-send that costs
  seconds, at the price of a durable high-water mark and a trust argument about
  half-written `DFU` contents. Not worth it until mesh delivery makes a
  re-send cost hours, and that design can add it.

## 9. Open decisions for the implementing session

- ~~**embassy-boot version vs `embassy-nrf` 0.10.**~~ Decided (#256):
  `embassy-boot-nrf` 0.11 / `embassy-boot` 0.7, measured at 3,512 B; §3.6's
  24 KiB allowance is kept, for the reason given under "The DK's bootloader
  as built".
- **The ESP32 rollback bootloader.** Answered (2026-12-12). Ben picks the
  option below.
  - **The bootloader `espflash` bundles has no rollback.** espflash builds its
    bootloaders from the `sdkconfig` fragments in
    `espflash/resources/bootloaders/manifest.yaml`. The ESP32 entry sets nothing
    beyond ESP-IDF's defaults, and `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`
    defaults to `n`. esp-hal#6936 (closed 2026-11-26) reports the same thing
    and says what follows from it: with the default setup, `New`,
    `PendingVerify` and `Aborted` have no effect, and "an update that never
    confirms is never rolled back". With that bootloader, §3.7 steps 2 to 6
    would do nothing. The board would boot a bad image again on every reset.
  - **The bundled bootloader also changes with the host's espflash.** The
    devShell's espflash 4.5.0 writes a bootloader that reports ESP-IDF
    `v5.5.1-838-gd66ebb86d2e`. espflash's `main` builds from ESP-IDF
    `release/v6.1` (`9a97f6c5`). So today, a board's bootloader depends on
    which espflash last flashed it. A pinned bootloader also ends that.
  - **`esp-bootloader-esp-idf` 0.5 needs no bump.** `ota::Ota` reads and
    writes an `otadata` entry's `ota_state` (`current_ota_state`,
    `set_current_ota_state`) and selects a slot by name
    (`set_current_app_partition`, public, `ota.rs:236`), and `PartitionTable::
    booted_partition` reads the booted slot from the MMU. That is all
    `EspOtaSlot` needs. It does **not** use `OtaUpdater::activate_next_partition`
    or `next_partition`, because on a blank `otadata` their "next slot" is the
    running image (below).
    - **Staging slot:** `EspOtaSlot` picks it itself, as the OTA slot that is
      not the booted one. With two slots that is `ota_1` when `ota_0` is
      booted and `ota_0` when `ota_1` is. It never asks which slot `otadata`
      *selects*, so the answer holds in every state `running_state` reports as
      `Confirmed`: blank, confirmed, and after a revert.
    - `arm`: select the staging slot with `set_current_app_partition`, with
      its state already `New`. The rollback bootloader turns `New` into
      `PendingVerify` on the trial boot. The state goes into the `otadata`
      entry *before* the write that selects it, because
      `set_current_app_partition` keeps whatever state the reused entry last
      held (`ota.rs:286-290`), often a previous image's `Valid`. Selecting
      first and setting `New` after would leave one sector write in which a
      power loss boots the new image as confirmed, so it never reverts. The
      library cannot write both at once, so `arm` writes only the `ota_state`
      field of the entry the library will write next, and leaves the sequence
      arithmetic to the library. ESP-IDF's `esp_ota_set_boot_partition`
      writes sequence and state together for the same reason. Re-arming the
      slot already selected (after a revert) is a single state write. On a blank `otadata`, `arm` first
      selects the booted slot and only then the staging slot, so that no
      sequence number 0 is ever written (below).
    - `confirm`: set the selected slot's state to `Valid`.
    - `running_state` returns one of the two `RunningState` values
      (`libs/wayfinder-fwupdate/src/slot.rs`), and nothing else:
      - the booted slot is the selected one and its state is `New` or
        `PendingVerify`: `Probation`;
      - otherwise: `Confirmed`. That includes a blank `otadata` and the state
        after a revert, which the two requirements below explain.

    Since #323, `Updater::begin` asks `running_state` before anything else. It
    refuses `Probation` with `Rejection::OnProbation`, because the staging slot
    then holds the previous image, the only one a rollback can boot. It fails
    `Begin` as a slot error if `running_state` errors. The ESP32 has the same
    hazard: during `PendingVerify`, the staging slot (the one not booted) is
    the rollback image. So `running_state`'s answer gates every update, not
    only `GetFirmwareStatus`, and `EspOtaSlot` must meet two requirements:

    1. **`running_state` never returns `Err` in a normal state.** A blank
       `otadata` (both sequence numbers `0xFFFFFFFF`) is the state every board
       is in after the one-time `espflash` reflash to the OTA table. The API
       does not read it as `Undefined`: `current_ota_state` and
       `set_current_ota_state` both return `Err(Error::InvalidState)` because
       no entry is selected (`ota.rs:327`, `:344` in 0.5.0). `running_state`
       must map `InvalidState` to `Confirmed`, and `confirm` must treat it as
       nothing to do. Under §3.1's layout there is no `factory` partition, so
       the bootloader boots `ota_0` and that image is running, with nothing
       on trial. If `running_state` errored instead, a freshly flashed board
       could never take its first update.

       Accepting `Begin` here is only safe because `EspOtaSlot` chooses the
       staging slot itself. The library's own choice is wrong in exactly this
       state. `next_ota_part` (`ota_updater.rs:89-113`) sees the selected
       partition as `Factory`, proposes `Ota0`, finds `Ota0` booted, and
       skips by computing `(Factory.ota_app_number() + 2) % 2`.
       `ota_app_number` is `0x00 - 0x10` (`partitions.rs:431-433`): it wraps
       to `0xF0` in `--release`, which sets no `overflow-checks`, so the
       result is `Ota0` again, the running image. A dev build panics on the
       subtraction instead. `activate_next_partition` would therefore stage
       the first update on every freshly flashed board over the image that is
       running it.

       Selecting `ota_1` straight from blank has a second trap.
       `set_current_app_partition` computes the new sequence number as
       `(1 + 1 + 2) % 2 = 0` (`ota.rs:266-269`), and `current_app_partition`
       then reads it back as `(0 - 1) % 2` (`ota.rs:206`), which is right only
       because `u32` wraps, and panics in a dev build. So from blank, `arm`
       selects `ota_0` first (sequence 1, the running image, its state left
       `Undefined`, which the bootloader treats as valid) and then `ota_1`
       (sequence 2).
    2. **After a revert, `running_state` returns `Confirmed`, never
       `Probation`.** After a revert the selected entry is the `Aborted` slot
       and the booted slot is the other one. Both setters act on the
       *selected* entry (the one with the higher sequence number), not on the
       booted one, so `confirm` must write only when the two match, and it
       therefore never clears this state. Reported as `Probation`, it would make
       `Begin` refuse every later update, permanently. `Confirmed` is also
       safe to stage over: the staging slot is the one that is not booted,
       which after a revert is the `Aborted` slot, not the running image. The
       revert reaches status the way it does on the nRF
       (`libs/wayfinder-nrf/src/fwslot.rs`): the board reads `otadata` at boot
       and passes `FirmwareAttemptOutcome::Reverted` as `last_attempt` to
       `FirmwareService::new`, not through `RunningState`.

    **Host tests that pin both**, against a fake `otadata`, land with
    `EspOtaSlot`:
    - blank `otadata`, booted `ota_0`: `running_state() == Confirmed`,
      `Begin` is accepted, the slot it stages into is `ota_1` and not the
      booted one, and after `arm` the fake's `otadata` holds sequence numbers
      1 and 2, never 0. The fake has to model the booted slot separately from
      `otadata` for this to mean anything;
    - the booted slot selected, state `New` or `PendingVerify`: `Probation`,
      and `Begin` is refused with `OnProbation`;
    - after a revert (selected slot `Aborted`, booted slot the other one):
      `Confirmed`, `Begin` is accepted, and the slot it stages into is the
      `Aborted` one;
    - after `confirm` on a `PendingVerify` image: `Confirmed`, `Begin` is
      accepted, and the slot it stages into is not the booted one.
  - **Options:**
    - **A. Check in one pinned bootloader binary (recommended).** Build it once
      with espflash's own recipe (`cargo build-bootloaders`, an alias for
      `cargo run -p xtask -- build-bootloaders` that exists only inside an
      espflash checkout; ESP-IDF at a named commit, the ESP32 fragment plus
      `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`). Commit the `.bin` beside
      `partitions.csv` (about 26 KB), with a note giving the IDF commit, the
      fragment and the SHA-256. Then pass `--bootloader` in
      `.cargo/config.toml`'s runner, which `just flash-esp32` also uses. This costs one
      ESP-IDF install on one machine once, and the repo never builds it again.
      It is the same trade `partitions.csv` already makes, with flash layout
      fixed at flash time by a file in the tree. The cost is a binary in git
      whose provenance is a written note, not a build.
    - **B. Build it in Nix.** A derivation from ESP-IDF at a pinned commit
      gives a reproducible bootloader, but it brings ESP-IDF's Python and
      CMake toolchain into `flake.nix` for 26 KB of output. Worth it only if
      the bootloader is expected to change often. It should not: it is the
      one image no update can replace (§4).
    - **C. Have the new image revert itself.** On a second unconfirmed boot,
      the image would mark its own slot `Invalid`. Not recommended: this puts the
      revert in the image under test, which is what §3.7 step 5 rules out. An
      image that faults before it reaches the check loops on itself forever.
  - **HIL confirmation, whichever is chosen.** Flash the pinned bootloader and
    the OTA table. First, on that board fresh from `espflash`, a
    `firmware push` must complete and the board must come back running
    `ota_1` (the blank-`otadata` case of requirement 1). Then arm an image that never confirms, then reset twice. The
    board must come back on the old slot with `otadata` reading `Aborted`, and
    `firmware status` must report the last attempt as reverted. A
    `firmware push` made after that must then be accepted (requirement 2).
    Doing the same with the stock bootloader should show the bad image booting
    both times. That run is the proof that the flag reached the binary.
- **Who moves the dongle's IRQ forwarding address:** the bootloader before it
  jumps, or the application first thing. The bootloader is cleaner (the app
  stays layout-agnostic). The application is easier to iterate on, because
  the bootloader is the piece not updatable in the field.

  **Answered in §3.6: nobody does.** `embassy-boot-nrf`'s `load` sets `VTOR`
  to ACTIVE, so the MBR's forwarding address is never read once the
  application runs.
- **Whether the dongle's Open Bootloader honours `NO_VALIDATION`** (§3.6).
  It decides whether the dongle can take A/B at all. The §7 HIL step answers
  it, and it must be answered before the dongle's bootloader is built.
- **`PROBATION_SECS`** and the exact health predicate. 60 s and §3.7's list
  are a starting point.
- **The watchdog timeout,** and where it is fed. It must exceed the longest
  legitimate stall: a page erase plus the slowest loop iteration.
- **Build and CI wiring:** a `just fw-image <board>` recipe (objcopy to `.bin`,
  then `wayfinderctl firmware sign`), and where the CI signing key and the
  dev key live.

## 10. Key file map

- `libs/wayfinder-protos/protos/wayfinder/v1alpha/wayfinder.proto`: `FirmwareManifest`, the
  four request and response pairs, and `BoardId`.
- `libs/wayfinder-protos/src/rpc.rs`: four `rpc_table!` entries, plus
  `RequestFacet::Device` and its doc.
- `libs/wayfinder-protos/src/service.rs`: route `Device`
  to the board's slot; host answers unsupported.
- `libs/wayfinder-fwupdate/` (new): `FirmwareSlot`, `Updater`, manifest
  canonical bytes and verification, unit tests.
- `libs/wayfinder-embedded-driver/src/lib.rs`: the mgmt arm routes Device
  kinds to a `&'static mut dyn FirmwareService` (`set_firmware`), and resets
  `RESTART_DELAY` after an armed `Finish` is answered.
- `libs/wayfinder-nrf/src/node.rs`: probation, confirm, and watchdog feed;
  `fault.rs`: reset-not-halt on probation; new `fwslot.rs`:
  `EmbassyBootSlot`.
- `bins/wayfinder-nrf52840{,-dongle}/memory.x` and `main.rs`: the layouts in
  §3.6; `DURABLE_STORE_BASE` is unchanged on both.
- `bins/wayfinder-nrf52840{,-dongle}-boot/` (new, own `[workspace]`): the
  embassy-boot bootloader binaries. Not members of their board's workspace,
  because Cargo would unify the application's `embassy-nrf` features
  (`time-driver-rtc1`, `gpiote`) into the bootloader, whose `init` would then
  start RTC1 and GPIOTE and hand them, interrupts enabled, to the application.
  A bootloader's image must not depend on what its application enables.
- `bins/wayfinder-esp32/partitions.csv`, plus a new `src/fwslot.rs`
  (`EspOtaSlot`) and `main.rs` (probation).
- `bins/wayfinder-ctl/src/`: a `firmware` command group (`sign`, `push`,
  `status`).
- `libs/wayfinder-client/src/firmware.rs`: what both front ends share: manifest
  decoding, the image check, the `.wffw` bundle format, and the single-chunk
  primitive.
- `bins/wayfinder-web/src/firmware.rs` and `components/firmware.rs`: the
  dashboard's Firmware tab, which pushes a `.wffw` bundle a step at a time
  (`bins/wayfinder-web/CLAUDE.md`, "Firmware updates").
- `libs/wayfinder-hil/tests/`: the three update scenarios in §7.
- `justfile`: `fw-image`, and the layout check from §7.
