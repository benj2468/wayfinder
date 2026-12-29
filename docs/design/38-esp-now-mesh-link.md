# 38: An ESP-NOW mesh link for the ESP32

**Status:** Accepted 2026-12-21, with unicast (§12 decision 1) and the other
recommendations as written. Implemented, **not yet run on a board**: §10's
"on a board" steps are all still to do, and §14 lists what changed in the
building.

**Scope:**

- **New:** `libs/espnow-link`, a `no_std` crate. It holds the on-air format,
  the peer table and an `EspNowLink<R>` that implements `LinkT` over a small
  `EspNowRadio` trait. It does not depend on `esp-radio`, so all of its logic
  runs under host tests.
- **Changed:** `bins/wayfinder-esp32`. It gets the `esp-radio` dependency,
  one heap moved into reclaimed DRAM (§4.5), the station-MAC override, an
  `EspNowRadio` impl over `esp_radio::esp_now`, and a `MeshLink::EspNow`
  variant. The interface stops being named `espnow(absent)`.
- **One test added, no behaviour changed:** `libs/wayfinder-embedded-driver`
  gets a test that pins `send` running to completion (§5).
- **Not touched:** the `LinkT` trait, `wayfinder-link-utils`, the routing core,
  the management API, `partitions.csv`, and every other board. ESP-NOW
  encryption stays off.

## 1. Motivation

The ESP32 runs the same router as every other board and serves the
management API, but it has no mesh medium. Its one interface is
`MeshLink::Absent` (`libs/wayfinder-esp/src/link.rs`). #70 lists ESP-NOW as
the last item between this board and a working node.

ESP-NOW suits `LinkT` well (#65). It needs no connection or association. It
addresses peers by a 6-byte MAC, which is the same width as wayfinder's `Mac`.
It has a native broadcast address, so one OGM flood is one send.

## 2. What was measured

The numbers below come from a spike on `main` at `f96e3b07`, built with
`esp-cargo build --release`. The spike added `esp-radio` 1.0.0-beta.1
(`esp-now` feature), brought up a `WifiController`, took `esp_now()`, and ran
a receive-then-broadcast loop beside the driver. The spike was not committed,
and **it never ran on a board**: every number here is read from the linked
ELF, and every statement about runtime behaviour below is read from
`esp-radio`'s source and constants, not observed.
`esp-radio` 1.0.0-beta.1 matches what the board already pins: `esp-hal ~1.2`,
`esp-alloc 0.11`, `esp-rtos 0.4`, and the fork's rustc 1.97 meets its MSRV of
1.95.

| ELF section (bytes) | `main` | spike | Δ |
|---|---:|---:|---:|
| `.text` | 338,426 | 658,498 | +320,072 |
| `.rodata` + `.rodata.wifi` | 91,060 | 151,912 | +60,852 |
| `.rwtext` + `.rwtext.wifi` (IRAM) | 9,060 | 60,696 | +51,636 |
| `.data` + `.data.wifi` | 14,164 | 20,636 | +6,472 |
| `.bss` | 76,336 | 92,672 | +16,336 |
| **flash** (`.vectors`+`.rwtext*`+`.data*`+`.rodata*`+`.text`) | 453,734 | 892,766 | **+439,032** |
| **statics** (`.data*` + `.bss`) | 90,500 | 113,308 | **+22,808** |
| `.stack` (what the linker hands out) | 106,104 | 83,296 | −22,808 |
| `.dram2_uninit` (the Wi-Fi heap, §4.5) | 0 | 65,536 | outside the 192 KB |

What this shows:

- **Flash is not a constraint.** The `factory` partition is 0x3E0000
  (3.9 MB), and the image stays under 0.9 MB.
- **IRAM fits.** The Wi-Fi blobs put 51 KB of code in IRAM, about 61 KB in
  total, out of the 128 KB the part has.
- **Static RAM is the real cost**, and the stack pays it. **As the spike
  stands, `just stack-budget-esp32` fails.** The justfile records the main
  task's poll frame at 22,480 B and the deepest chain at 57,872 B. Against
  the spike's 83,296 B stack those are 27% (limit 24%) and 69% (limit 60%).
  §4.5 is how the design gets the stack back, and the gate passes on its
  numbers without moving either limit.
- **The Wi-Fi heap does not have to come out of the 192 KB.** esp-hal's
  `ld/esp32/memory.x` declares a `dram2_seg` of **98,768 bytes** at
  `0x3ffe7e30`. It is DRAM past the ROM's data and stacks, which the
  second-stage bootloader used and which is free once the app runs. Today's
  image places nothing there. The spike put a 64 KiB heap region in it, and
  the 192 KB budget did not move.

## 3. Goals and non-goals

**Goals**

- Two ESP32s converge on each other's OGMs over ESP-NOW and pass a unicast.
  The link reports RSSI through `LinkMetrics` (#65's "done when").
- Every byte that arrives over the air is parsed by host-tested, fuzzed code
  that never panics and never allocates.
- Unicast uses ESP-NOW's MAC-layer acknowledgement and retries. That is
  something the medium does inside its own driver, so it does not touch the
  fire-and-forget `LinkT`. Whether to take unicast at all is §12 decision 1.

**Non-goals**

- **Talking to a non-ESP32 node over ESP-NOW.** ESP-NOW is a vendor action
  frame (OUI `18:fe:34`). A Linux host could inject it in monitor mode, but
  that is a separate carrier and a separate ticket. Until then an ESP-NOW
  segment holds only ESP32s, and the board reaches the rest of the mesh only
  through a second medium (#69, or a future ESP32-S3/C6).
- **ESP-NOW encryption (PMK/LMK).** Wayfinder offers authenticity and
  segregation, not confidentiality (root `CLAUDE.md`). Broadcast frames cannot
  be encrypted at all. Per-peer encryption would also cap the peer table at 6.
  Link-layer protection is design 27's job (§7).
- **Runtime channel or rate configuration.** That is #14. The channel is a
  board constant (§4.6).
- **Raising the ESP32's `max_frame_len` above 512.** A single ESP-NOW v2 frame
  could carry about 1.4 KB, but the profile is a separate RAM decision.
- **ESP32-S3/C6.** The crate split in §4.1 makes them cheap later.

## 4. Design

### 4.1 Crate split

The same split `lora-link` uses: a chip-free crate holds the logic, and the
board holds the glue to the chip.

```rust
// libs/espnow-link
pub trait EspNowRadio {
    /// Transmit `bytes` to `dst` (a peer already registered, or BROADCAST).
    /// Resolves when the radio's send callback fires, or with `Wedged` once
    /// the board's timeout (§4.4) has expired first.
    async fn send(&mut self, dst: [u8; 6], bytes: &[u8]) -> Result<(), RadioTxError>;
    /// The next received frame, copied into `buf`.
    async fn recv(&mut self, buf: &mut [u8; MAX_ESPNOW_LEN]) -> RadioRx;
    fn add_peer(&mut self, mac: [u8; 6]) -> Result<(), PeerError>;
    fn remove_peer(&mut self, mac: [u8; 6]);
    /// Free and peak-used heap bytes, for the counter line in §8.
    /// `None` where the radio has no heap to report (the host fake).
    fn heap(&self) -> Option<HeapUse> { None }
}

pub struct RadioRx { pub src: [u8; 6], pub len: usize, pub rssi_dbm: i32 }
pub enum RadioTxError { NoAck, Wedged, Other }

pub struct EspNowLink<R: EspNowRadio> { /* radio, peer table, rx buffer, counters */ }
impl<R: EspNowRadio> LinkT for EspNowLink<R> { … }
```

Each half has its own reason:

- **The chip features stay in the leaf binary.** `esp-radio` needs exactly
  one chip feature (`esp32`, `esp32s3`, …). If a library crate depended on it,
  the library would have to forward the features, which is the same mistake
  the logging rules forbid for sinks.
- **All of the parsing, peer and metric logic is host-testable** against a
  fake radio. Without this split, none of it would run anywhere but a board.

The board's `impl EspNowRadio` is roughly 80 lines over `EspNowSender`,
`EspNowReceiver` and `EspNowManager`. It copies each received
`ReceivedData` into the link's buffer and drops the `Box` straight away.

### 4.2 On-air format

One ESP-NOW **v2** frame carries one mesh frame:

```text
byte 0      0x57  magic ('W')
byte 1      0x01  format version
byte 2..16  [dst:6][src:6][protocol:2]    the LinkFrame header (LINK_HEADER_LEN)
byte 16..   payload
```

- **No fragmentation.** The ESP-NOW v2 maximum is 1470 bytes
  (`ESP_NOW_MAX_DATA_LEN_V2`). The largest frame this board builds is 512
  (`max_frame_len`), so it always fits in one frame. `wayfinder-link-utils`'
  `Reassembler` is not used, which removes per-sender reassembly state, a
  loss multiplier, and a whole class of malformed-fragment input. A send
  whose frame would exceed `MAX_ESPNOW_LEN − 2` returns
  `LinkError::BufferFull`. The router never produces one at this profile, and
  the link must never truncate.

  **This rests on an unobserved premise:** that the blob `esp-radio` links
  sends and receives v2 frames over 250 bytes. That is read from the
  constants and from `esp_now_get_version`'s binding, not seen on air. HIL
  step 3 (§10) passes a maximum-size frame both ways. If it fails, §9.2
  becomes the design: PR 1's format gains `wayfinder-link-utils`
  fragmentation at 250 bytes, and since nothing has shipped, the version
  byte stays `0x01`.
- **The magic and version bytes** exist because ESP-NOW is a popular hobby
  protocol: other devices on the same channel broadcast their own payloads,
  and without the tag those payloads would be parsed as mesh frames. They also
  set the migration rule for a format change (§6). A frame whose tag does not
  match is dropped with `trace!("drop: not a wayfinder frame")`. A frame with
  the right magic and an unknown version is dropped with
  `trace!(?src, len, version, "drop: unknown version")`.
- **The inner `src` must equal the ESP-NOW source address**, or the frame is
  dropped (`"drop: src mismatch"`). This is not a security boundary (§7). It
  catches a sender whose station MAC is not its mesh `Mac` (§4.3), which
  would otherwise make unicast replies silently fail.
- The inner header is reused (`wayfinder_link_utils::Framing::assemble_frame`
  and `decode_frame`) rather than derived from the ESP-NOW header. That costs
  12 bytes per frame (under 1% of the MTU), shares the encoder the other media
  use, and keeps `decode_frame` as the one place a `LinkFrame` is parsed. No
  `dst` filtering is done in the link: the router already drops unicast frames
  addressed to another node (`libs/wayfinder/src/lib.rs`, the
  `dst != self_ident` check).

### 4.3 Station MAC = mesh `Mac`

This section exists only because of unicast (§12 decision 1).

ESP-NOW addresses a unicast by the receiver's **radio** MAC, and the router
names next hops by **mesh** `Mac`. The board makes the two the same: before
`WifiController::new`, it calls
`esp_hal::efuse::override_mac_address(MacAddress::new_eui48(node_mac.0))`.
The station interface takes the base MAC unchanged, so the station MAC is the
mesh `Mac`. A mesh `Mac` is already locally administered and unicast
(`wayfinder_auth::mac::force_locally_administered_unicast`), which is a valid
802.11 source address.

With this, a next hop needs no lookup and no mesh-to-radio map. The override
has to happen before the controller exists, and the identity is resolved
before the driver today, so the bring-up order already allows it. If the
override returns `Err`, the board brings the slot up as `MeshLink::Absent`
with an `error!`. It must not fall back to the factory MAC, because unicast
would then silently fail on every neighbour.

### 4.4 Peers, unicast, and how long a send can take

ESP-NOW sends a unicast only to a registered peer, holds at most 20 peers
(`ESP_NOW_MAX_TOTAL_PEER_NUM`), and pre-registers broadcast.

- **`send` to `Mac::BROADCAST`** goes out as an ESP-NOW broadcast: no ACK, one
  transmission reaches every neighbour.
- **`send` to a unicast `Mac`** registers the peer on first use and then sends
  unicast. The link keeps an LRU table of `PEERS = 16` registered MACs (19
  would fit; 16 leaves room for the broadcast entry and margin). When the
  table is full, the least recently sent-to peer is removed. A
  `PeerError` from `add_peer` falls back to sending that frame as a broadcast,
  which receivers still accept, because the router filters on the inner `dst`.
  The fallback is counted (§8).
- **A unicast that gets no MAC ACK** (`RadioTxError::NoAck`, after the Wi-Fi
  MAC's own retries) is reported as `Ok(len)`, with
  `trace!(?dst, "tx: unicast unacknowledged")` and a counter. The frame was
  transmitted, so leaving it out of `record_tx` would understate airtime.
  Recovering it is the routing layer's job, through TQ and Trickle, per the
  `LinkT` contract. `RadioTxError::Other` (for example
  `ESP_ERR_ESPNOW_NO_MEM`) maps to `LinkError::TransmitFailed`, which the
  driver already logs at `trace!` as a busy medium.
- **`fan_out`** returns `FanOut::broadcast(MAX_FRAME_LEN)`, the declaration
  every broadcast medium here makes, with threshold 2.

**How long one unicast to a dead next hop takes.** `esp-radio`'s
`SendFuture` has no timeout: it resolves when the blob's send callback fires,
and the driver awaits it with neither `recv` nor the management arm polled.
Espressif does not document ESP-NOW's retry limit, so this assumes 802.11's
default of 7 attempts, at the 1 Mbps rate of §4.6:

| per attempt | µs |
|---|---:|
| long preamble + PLCP header | 192 |
| 573 B on air (530 B payload + ~43 B action-frame, vendor IE and FCS) at 1 Mbps | 4,584 |
| DIFS + ACK timeout | ~360 |
| **one attempt** | **~5,140** |

Seven attempts are ~36 ms. Their random backoffs, at the worst draw of each
doubling contention window (31, 63, … 1023, 1023 slots of 20 µs), add
~61 ms. **One dead-next-hop unicast holds the loop for up to ~100 ms**; a
live one takes ~5 ms. HIL step 5 measures the real figure.

What that costs:

- **The receive queue.** `esp-radio` keeps receiving into its 10-deep queue
  while the loop is held, and drops the oldest when it is full. A saturated
  channel delivers at most ~20 maximum-size frames in 100 ms, so a stall can
  lose up to ~10 received frames. Small frames (OGMs) arrive faster and lose
  more. These are ordinary radio losses that BATMAN measures through TQ.
- **A burst toward the dead hop.** Each staged frame to it costs another
  ~100 ms. To bound that, **the link stops waiting on a peer that does not
  answer**: after 3 consecutive `NoAck`s to one peer, it sends to that peer
  as an ESP-NOW broadcast (one transmission, ~5 ms, no retries), and goes
  back to unicast the first time it receives a frame from that peer. The
  router keeps choosing the hop until its TQ decays, but the loop pays
  ~300 ms once per dead neighbour, not ~100 ms per frame. An asymmetric
  neighbour (heard, but never acknowledging) re-promotes on every frame it
  sends and so costs ~300 ms per re-promotion; BATMAN's bidirectional TQ
  keeps such a hop from being chosen, which bounds it, and PR 1's demotion
  test covers the re-promote-then-demote cycle. This is policy
  inside the medium's own driver, as the `LinkT` rules require, and it is
  host-tested against the fake radio.
- **The management arm** waits at most the same ~100 ms per frame. A
  `wayfinderctl --serial` request at 115200 baud already takes longer than
  that to arrive.

**If the callback never fires.** That would be a blob bug, since every
accepted `esp_now_send` is reported once, success or failure. But the loop
would hang with no way to ask why. Dropping a pending `SendFuture` is unsafe
only because **the next send** would read the late callback's status
(`ESP_NOW_SEND_CB_INVOKED` is one global flag that each send clears). So the
design is:

- The board's `send` races the `SendFuture` against a **1 s** timer, ten
  times the worst case above. On timeout it drops the future and returns
  `RadioTxError::Wedged`.
- The link latches `Wedged`. From then on **it never calls `radio.send`
  again**: `send` returns `LinkError::NotPresent` and `recv` stays pending,
  exactly like `MeshLink::Absent`. It logs one
  `error!("espnow: send callback never fired, link retired")`.
- The node keeps routing its tables and serving the management API, so the
  `error!` is readable over `GetLogs`. Recovery is a reset.

A late callback after retirement is harmless, because no send will read it.

### 4.5 RAM: one heap, in `dram2`

The Wi-Fi blobs allocate from the global `esp-alloc` heap, the same one the
management API's framing buffers use. Today that heap is 32 KiB in `.bss`,
inside the 192 KB. **The design moves it to `dram2` and grows it, so one
reclaimed 96 KiB heap serves both**:

```rust
esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 96 * 1024);
```

replacing today's `heap_allocator!(size: HEAP_SIZE_BYTES)`.

- **The stack gets 32 KiB back.** Statics become 113,308 − 32,768 =
  **80,540 B**, and the stack 83,296 + 32,768 = **116,064 B**. Against that,
  today's poll frame is 19.4% (limit 24%, i.e. 27,855 B) and the deepest
  chain 49.9% (limit 60%, i.e. 69,638 B). That is ~5 KB of room for the link
  future in the poll frame and ~11.7 KB on the chain. PR 2 runs the gate on
  the real image and quotes the new table. The table lives in the justfile's
  comment above `stack-budget-esp32`, so updating it is an out-of-lane edit
  listed in that PR. Neither percentage moves.
- **The arithmetic.** 96 KiB is 98,304 B, which leaves **464 B** of
  `dram2_seg` (98,768 B). The spike placed 64 KiB there; **96 KiB is
  untested**, as is the 32 KiB that moves. PR 2's build shows whether the
  linker accepts it. HIL step 1 shows whether the bootloader leaves it alone.
- **Bump `esp-bootloader-esp-idf` from 0.5.0 to 0.6.0.** Version 0.5.0
  enables `__esp_idf_bootloader` on `esp-hal-procmacros` 0.22, but `esp-hal`
  1.2.1 uses 0.23, so `ram(reclaimed)` fails to compile today ("requires the
  esp-idf bootloader"). Version 0.6.0 depends on 0.23. If the bump does not
  resolve, `#[unsafe(link_section = ".dram2_uninit")]` on the macro is
  equivalent; the spike used it.

**Is 96 KiB enough?** `esp-radio`'s quick start sizes its heap at 100 KiB
(64 reclaimed plus 36), for a general Wi-Fi station. This design needs less,
because it bounds every Wi-Fi buffer pool and runs no IP stack:

| heap user | worst case |
|---|---:|
| management API (today's whole heap) | 32,768 |
| static RX buffers, `static_rx_buf_num: 6` × ~1.6 KB | 9,600 |
| dynamic RX buffers, `dynamic_rx_buf_num: 8` × ~1.6 KB | 12,800 |
| dynamic TX buffers, `dynamic_tx_buf_num: 4` × ~1.6 KB | 6,400 |
| `esp-radio`'s ESP-NOW receive queue, 10 × 1470 | 14,700 |
| **subtotal** | **76,268** |
| blob internal state | the remaining ~22 KB |

The default `dynamic_rx_buf_num: 32` alone could pin 51 KB under a flood,
which is why these are bounds and not tuning. Four TX buffers are enough
because the link has one send in flight at a time. With `rx_ba_win` at its
default of 6, both of `ControllerConfig::validate`'s checks pass (6 < 8 and
6 < 2 × 6). **An allocation failure is `handle_alloc_error`, which resets the
board, and a remote sender can push towards it** (§7). The table's last row
is the one nobody has measured, so HIL step 1 sets the pass mark: the free
heap after Wi-Fi init must be at least **69 KiB**: everything in the table
that is allocated after init (dynamic RX, dynamic TX, the receive queue and
the management API, 66,668 B), plus 4 KiB of margin. The static RX buffers
are allocated during init, so they are already out of that number. Below that, Ben's choice is §12 decision 2's fallback.

### 4.6 Channel and rate

- **Channel 1**, a board constant `ESPNOW_CHANNEL`, set through
  `EspNowManager::set_channel` at bring-up. Every node on a segment must
  share it. Making it runtime-configurable is #14's job.
- **The PHY rate stays at the ESP-NOW default** (1 Mbps 802.11b). That is the
  longest-range choice and the one every ESP32 can receive. Tuning it per
  peer (`set_peer_rate`) is radio timing: it needs a board to measure and
  goes in its own PR.
- The `TRICKLE` entry in `main.rs` (1 s to 20 s) stays as is. Its comment
  already says to retune it on hardware.

### 4.7 Bring-up

In `main`, after `identity::resolve` and before `Driver::init_with_capacities`:

1. Call `override_mac_address(node_mac)` (§4.3).
2. Call `WifiController::new` with the §4.5 buffer counts. (`ControllerConfig`'s
   fields are private; they are set through its builder-style setters.) Then
   `esp_now()`, then `set_channel`, then check that `version()` is 2.
3. On any failure, the slot is `MeshLink::Absent`, with one `error!` naming
   the step. The board keeps serving the management API, so the failure can
   be read over `GetLogs`. A board that halts cannot be asked why it halted.
   One exception: `esp_now()` itself `expect`s on `esp_now_init`, so a
   failure there is a panic, which `esp-backtrace` reports. That is
   acceptable at bring-up.
4. Send one **probe frame**: a maximum-length broadcast (2 + 512 bytes) with
   the wayfinder magic and version `0xFF`. Every receiver drops it as an
   unknown version, and its `trace!` line records the length that arrived.
   It costs one frame per boot, and it is how HIL step 3 sees a v2 broadcast
   over 250 bytes.
5. The `wayfinder started` line reports `espnow = true`, the ESP-NOW
   version, and the free heap after Wi-Fi init (`esp_alloc::HEAP.free()`).
   `NAMES` becomes `["espnow"]`, removing the `(absent)` suffix in the same
   change, as `main.rs` asks.

The link's `recv` and `send` run inside the driver's existing `select`, so no
new task is added. Only one ESP-NOW receive future may exist at a time
(`esp-radio`'s `ReceiveFuture` docs), and the driver holds exactly one per
link.

## 5. Correctness and edge cases

- **Remote input never panics or allocates in our code.** The board's
  `recv` copies `min(len, MAX_ESPNOW_LEN)` bytes. `esp-radio` already caps a
  payload at 1470, and an over-length one is dropped, not truncated. The link
  then checks the 2-byte tag, the length (≥ 2 + `LINK_HEADER_LEN`), and the
  `decode_frame` result. A fuzz target (`libs/espnow-link/fuzz`) runs the
  receive path over arbitrary `(src, bytes)` for a few bounded minutes before
  the PR.
- **Cancel-safety.** The driver drops `recv` when the OGM timer wins the
  `select`. The board's `recv` awaits `receive_async()`, which pops only when
  it resolves, so a dropped future loses nothing. The `send` side is not
  cancel-safe (§4.4): a dropped `SendFuture` corrupts the next send's status.
  The driver awaits `send` to completion and never races it: `dispatch` runs
  only after the `select`'s futures are dropped
  (`libs/wayfinder-embedded-driver/src/lib.rs`, the comment above
  `dispatch(...)` in `run`), and `send_on` awaits `link.send` directly. The
  one drop this design does make, on the 1 s timeout, retires the link so no
  later send exists (§4.4).
- **No driver test pins that today.** The driver's tests use links whose
  `send` is ready on first poll, so a change that raced `send` against the
  timer or the management arm would still pass them. PR 1 adds one:
  a fake `LinkT` whose `send` returns `Pending` on its first poll and records
  whether it was dropped before completing, driven through
  `run_once_with_mgmt` with the timer and a management query both ready. It
  asserts the send completed and was never dropped. `libs/wayfinder-embedded-driver`
  is in the firmware lane, so this is not an out-of-lane edit.
- **The 20-peer cap** cannot be hit, because the LRU in §4.4 removes a peer
  before it adds one.
- **A neighbour seen only by broadcast** never takes a peer slot. Slots go
  only to unicast next hops, which matches what the router actually uses.
- **Hidden terminals and loss.** Broadcast OGMs have no ACK. BATMAN already
  expects that, since it measures loss through TQ.

## 6. Migration and versioning

This is a new medium, so no older format exists. The version byte sets the
rule for later: a receiver drops any version it does not know, rather than
guessing. A future change ships to every board first as "accept v1 and v2,
send v1", and only then switches to sending v2. Boards are reflashed by hand,
so mixed versions will share a channel for a long time. Version `0xFF` is
reserved for the bring-up probe (§4.7) and is never a format.

The ESP-NOW protocol version is a separate matter. A v1 receiver drops
payloads over 250 bytes. Every board links the same `esp-radio` blob, whose
headers say it implements v2, and bring-up refuses to start the link on any
version but 2 (§4.7). A mixed v1/v2 segment therefore never forms silently.
That the blob really carries over 250 bytes is HIL step 3's job to show
(§4.2).

## 7. Security considerations

The link adds a wire format that any radio on the channel can write to. It
adds no authenticity of its own. Authenticity stays where it is today, above
the link: OGM auth and pairwise tags (designs 03 and 24) when the mesh has a
trust anchor, and nothing when it does not. The specific exposures:

- **Every foreign ESP-NOW frame costs a heap allocation and a copy before our
  tag check.** `esp-radio` boxes each received payload in its callback, and
  our code sees it only after the board copies it out. The cost is bounded:
  the receive queue holds 10 and drops the oldest (14.7 KB at most), and the
  Wi-Fi RX pools are capped (§4.5). A flood can still evict our own frames
  from that queue. That is a jam, which any transmitter on the channel can
  already cause. It is not a new capability. A flood that pushes the heap
  past its budget resets the board (`handle_alloc_error`). The §4.5 bounds
  exist to prevent that, and HIL step 4 tests it.
- **A forged `src` passes the mismatch check.** An attacker sets the ESP-NOW
  source and the inner `src` to the same victim MAC. The check (§4.2) exists
  only to catch a misconfigured honest sender. Impersonation is what OGM and
  frame authentication answer. Without a trust anchor, an ESP-NOW segment is
  as open as every other unauthenticated medium here.
- **An ACK is never evidence of delivery.** A station that clones a
  neighbour's MAC acknowledges unicasts meant for it and can then discard
  them. The design uses the ACK for exactly two things: the
  `unicast_unacked` counter and the switch to broadcast after 3 `NoAck`s
  (§4.4). Neither feeds TQ or route selection. An attacker that forges ACKs
  keeps the link on unicast, which is what an honest peer gets. An attacker
  that suppresses them pushes it to broadcast, which receivers still accept.
- **Peer-table churn.** Peers are added only when the router sends a unicast
  to a next hop, so a remote party cannot add one directly. With no trust
  anchor, a party that advertises many originators can make the router pick
  many next hops. That costs LRU evictions (`add_peer`/`remove_peer` calls),
  never more than 16 slots.
- **Retiring the link (§4.4) is not reachable from the air.** It needs the
  blob to accept a send and never report it, which no received frame causes.
- **Design 27 (link-layer encryption).** `EspNowLink` is a plain `LinkT`, so
  design 27's decorator wraps it unchanged. Its 27 B of overhead plus the 2 B
  tag and 14 B header on a 512 B frame is 555 B, well inside one 1470 B v2
  frame, so the decorator causes no fragmentation here. ESP-NOW's own PMK/LMK
  stays off (§3): it cannot cover broadcast, which is most of this link's
  traffic.

## 8. Observability

- `LinkMetrics.rssi_dbm` comes from `RxControlInfo.rssi`, clamped into `i16`.
  `quality` stays `None`, so the engine derives it from RSSI the way it does
  for other media that report only RSSI. No LQI mapping is invented.
- The link keeps five counters on its own struct: `unicast_unacked`,
  `peer_fallback_broadcast`, `peer_demoted` (the 3-`NoAck` switch in §4.4),
  `rx_foreign` (wrong tag) and `rx_malformed`. Each event also has a
  `trace!`.
- **How Ben reads them on a board.** On each broadcast send, which is at the
  OGM cadence (1 s to 20 s), the link emits one line if any counter has
  changed since the last one:
  `debug!(unicast_unacked, peer_fallback_broadcast, peer_demoted, rx_foreign,
  rx_malformed, heap_free, heap_max_used, "espnow counters")`. The heap
  fields come from `EspNowRadio::heap`, which the board answers from
  `esp_alloc::HEAP.stats()` with `esp-alloc`'s `internal-heap-stats` feature
  on (that feature is what records `max_usage`). The line is bounded by the
  OGM timer, not by received traffic, so a flood cannot multiply it. Ben
  raises the filter to `espnow_link=debug` from `wayfinder-tui --serial`'s
  log-level control (`SetLogLevel`; `wayfinderctl` has no such subcommand),
  then reads the lines with `wayfinderctl --serial … logs`.
- Surfacing the counters through the management API is an `add-metric`
  change through the routing core, which is out of this lane. That is
  filed as #213.

## 9. Alternatives considered

### 9.1 Broadcast-only

No peer table, and every frame goes to `ff:ff:ff:ff:ff:ff`. #65 suggests it
as a first step. This design takes unicast because ESP-NOW's MAC-layer ACK
and retries are the main reliability advantage this medium has over the LoRa
links. That reasoning is not backed by a measurement, and unicast costs more
than the peer table. Everything below exists only because of unicast:

- the station-MAC override and its `Absent` failure mode (§4.3);
- the LRU peer table and its fallback (§4.4);
- a send that can hold the loop for ~100 ms, the 3-`NoAck` demotion that
  bounds it, and the 1 s timeout that retires the link (§4.4);
- the MAC-clone and ACK-forgery considerations (§7).

Broadcast-only has none of that: every send is one transmission of ~5 ms
with no retries, and the callback-never-fires case is the only part of §4.4
it keeps. It loses per-hop retransmission, so a unicast crosses each hop
once, like LoRa. This is §12 decision 1.

### 9.2 Fragmenting at the v1 MTU (250 bytes) with `wayfinder-link-utils`

This would interoperate with v1 devices, but no v1 device runs wayfinder.
A 512-byte frame would become 3 transmissions with no per-fragment ACK on
broadcast, so losing any one loses the frame. The `Reassembler` (4 × 512 B)
and its malformed-fragment surface would also come back. v2 makes this
unnecessary, if HIL step 3 confirms v2 (§4.2). If it does not, this becomes
the design.

### 9.3 Deriving `dst`/`src` from the ESP-NOW header

This would save 12 bytes per frame (under 1%). It would also need a second
frame encoder beside `Framing`, and it would make a station-MAC mismatch
undetectable instead of a counted drop.

### 9.4 An `esp-radio` dependency inside `libs/espnow-link`

Rejected in §4.1: it forces chip-feature forwarding through a library, and
the logic could then no longer be tested on the host.

### 9.5 Keeping the 32 KiB heap in the 192 KB

Then only the 64 KiB Wi-Fi heap goes to `dram2`, which the spike tested. It
leaves the stack at 83,296 B, and the gate fails at both limits (§2). Making
it pass would mean raising the percentages, which the justfile forbids
without re-deriving its table, or shrinking the `esp32` capacity profile by
~10 KB of statics. Rejected because `dram2` has room for both heaps.

### 9.6 Spending the 192 KB on the Wi-Fi heap

Rejected for the same reason, and by more: 64 KiB taken from the stack would
leave ~19 KB, below the poll frame alone.

## 10. Evidence plan

**Off the board** (the implementing PRs):

- Host tests in `libs/espnow-link`, red first: round-trip a frame; reject a
  wrong tag, a runt, an unknown version, and `src` ≠ ESP-NOW source; refuse
  an oversized send with `BufferFull`; the LRU adds a peer on the first
  unicast and evicts the least recently used one at capacity; fall back to
  broadcast on a `PeerError`; report `NoAck` as `Ok` and count it; demote a
  peer to broadcast after 3 consecutive `NoAck`s and restore it on a frame
  received from it, then demote it again after 3 more (the asymmetric
  neighbour of §4.4); after `Wedged`, never call `radio.send` again and
  return `NotPresent`; emit the counter line only on a broadcast send after
  a change; take RSSI into `LinkMetrics`; send broadcast without registering
  a peer.
- The driver test in §5.
- Fuzz the receive path.
- `just build-esp32`, `just clippy-esp32` and `just stack-budget-esp32`, with
  flash, statics and the stack-gate table quoted before and after against §2
  and §4.5.

**On a board** (Ben, two ESP32 dev boards on one channel, a third for step 4).
Raise the filter as in §8 first.

1. Flash both. Each `wayfinder started` line has `espnow = true`, version 2,
   and a free heap after Wi-Fi init of **at least 69 KiB** (§4.5).
2. Over `wayfinderctl --serial`, each node's link-quality table shows the
   other within three Trickle intervals, with an RSSI.
3. **Frames over 250 bytes, both ways.**
   - Broadcast: reset one board. The other logs `drop: not a mesh frame` with
     `len = 514` and `reason = UnknownVersion(255)` for the bring-up probe
     (§4.7), at `espnow_link=trace`. Then swap the boards.
   - Unicast: `wayfinderctl --serial … ping <other node's mac>` gets replies in
     each direction. This shows that unicast works, **not** that a large one
     does: a node caps `--size` at 64 bytes (`MAX_PING_PAYLOAD`) without
     refusing more, so no command sends a unicast over 250 bytes yet (wf-k7pz).
   - If the broadcast fails, v2 is not what the blob does: §9.2 becomes the
     design and PR 1's format changes (§4.2).
   - In the counter line, `unicast_unacked` stays near 0 at a metre apart.
4. **Flood.** A third ESP32 broadcasts junk ESP-NOW frames at full rate for
   a minute. **The pass mark is that neither node resets**, and `rx_foreign`
   rises in the counter line. `heap_max_used` is recorded, not judged: on a
   96 KiB heap it cannot exceed 96 KiB, and an exhausted heap shows up as a
   reset.
5. **A dead next hop.** With a ping running from A to B, power B off.
   `peer_demoted` reaches 1 on A, A stays reachable over `--serial` with no
   visible stall, and no `link retired` line appears. Timestamps of A's
   `tx: unicast unacknowledged` traces give the per-send duration that §4.4
   estimates at ~100 ms.

## 11. Implementation order

1. **`feat(espnow-link): an esp-now link core, host-tested`**: the crate,
   tests, a fuzz target, a root workspace member line, and the driver test
   in §5. No board changes.
2. **`feat(esp32): route over esp-now`**: the board half (§4.3–§4.7), with
   the justfile's stack table updated (out of lane, listed). This one needs
   a HIL run.

## 12. Open decisions for Ben

1. **Unicast, or broadcast-only** (§9.1), the question #65 calls the design
   question. Unicast buys per-hop ACK and retries. It costs the station-MAC
   override (§4.3), the peer table, a send that can hold the loop for
   ~100 ms with the demotion and timeout that bound it (§4.4), and two of
   §7's considerations. **Recommended: unicast**, because the retries are
   the one property that makes this medium better than LoRa for a multi-hop
   unicast. The reasoning is unmeasured, though. If Ben prefers to measure
   first, broadcast-only is a strict subset: PR 1 ships without §4.3/§4.4's
   unicast half, and unicast becomes a later PR.
2. **The RAM layout** (§4.5): move the existing 32 KiB heap into `dram2` as
   one 96 KiB heap shared with Wi-Fi. **Recommended: yes.** It is the only
   option that passes the stack gate without moving its limits or shrinking
   the profile. If HIL step 1 shows less than 69 KiB free, the fallback is a
   second heap region in the 192 KB for the shortfall (`esp-alloc` takes
   several), paid for by trimming the `esp32` profile's statics (§9.5) so
   the stack gate still passes. Lowering the Wi-Fi bounds further is not
   recommended: they already sit near the minimum `validate` accepts.
3. **Accept ESP-NOW v2 as required** (§4.2, §6). Recommended: yes, subject to
   HIL step 3. The alternative is §9.2.
4. **The channel constant** (§4.6): channel 1, or another one the lab's
   Wi-Fi does not use. Recommended: 1, changed later through #14.

The crate name `espnow-link`, alongside `lora-link`, is taken as written.

## 13. Key file map

- `libs/wayfinder-esp/src/link.rs`: the `MeshLink::EspNow` variant and the
  `EspNowRadio` impl over `esp_radio::esp_now`, including the 1 s send
  timeout.
- `bins/wayfinder-esp32/src/main.rs`: the heap (line 162, moved to `dram2`),
  the MAC override and Wi-Fi bring-up before `Driver::init_with_capacities`
  (line 245), `NAMES` (line 133), the `wayfinder started` fields (line 279),
  and the `esp32` profile's doc comment (lines 82-85), which says frames
  "arrive fragmented and are reassembled … by `wayfinder-link-utils`". This
  design makes that false, so PR 2 rewrites it.
- `bins/wayfinder-esp32/Cargo.toml`: `esp-radio` (`esp32`, `esp-now`,
  `unstable`), `esp-rtos`'s `esp-radio` feature, `esp-alloc`'s
  `internal-heap-stats`, and `esp-bootloader-esp-idf` 0.6.
- `libs/espnow-link/src/lib.rs`: new (§4.1, §4.2, §4.4).
- `libs/wayfinder-embedded-driver/src/lib.rs`: the §5 test only.
- `libs/wayfinder-link-utils/src/framing.rs`: `Framing::assemble_frame` and
  `decode_frame`, reused and unchanged.
- `libs/lora-link/src/link.rs`: the shape to copy for a chip-free `LinkT`.
- `justfile`, the comment above `stack-budget-esp32`: its table, re-derived
  in PR 2 (out of lane).
- `bins/wayfinder-esp32/CLAUDE.md` ("has no mesh medium yet", and the 32 KiB
  heap counted in its statics) and the root `CLAUDE.md` (the board's entry and
  the radio-drivers map) get updated in PR 2.
- `esp-radio` 1.0.0-beta.1 `src/esp_now/mod.rs`: `RECEIVE_QUEUE_SIZE` (10),
  `SendFuture`'s drop rule and its global `ESP_NOW_SEND_CB_INVOKED`, and
  `ReceivedData`'s `Box`.

## 14. As built

Differences from the sections above, all found while building it:

- **All three ESP boards, not only the ESP32** (a §3 non-goal). The glue is in
  `libs/wayfinder-esp/src/espnow.rs` with no chip `cfg`, so the S3 and C6 cost
  a few lines each. The C6 is the one that matters first: CI builds it, and one
  is on the rig.
- **One PR, not two** (§11), as separate commits.
- **`esp-bootloader-esp-idf` stays at 0.5.0** (§4.5). The heap uses the
  equivalent `link_section`, so the update path's dependency does not move.
- **On the S3 and C6 the 96 KiB heap is plain `.bss`.** They have the DRAM, and
  the C6 has no `dram2`.
- **`sta_disconnected_pm` is off.** This station never connects, and that
  setting lets a disconnected one sleep its receiver.
- **Bring-up checks that the station address took**, by reading it back, and
  the interface is still named `espnow(absent)` when the radio fails.
- **The receive buffer is 514 bytes, not 1470** (§4.1). A longer payload cannot
  be a frame the router accepts, so it is dropped by its reported length.
- **An exhausted heap halts a confirmed ESP32 image rather than resetting it**
  (§4.5, §7 say it resets). That is design 31 §3.7's rule for a fatal error
  outside probation. HIL step 4's flood should be judged with that in mind.

Measured from the linked `--release` images (a local toolchain, not CI's):

| | flash | stack region | main poll frame | deepest chain |
|---|---:|---:|---:|---:|
| ESP32 before | 449,338 | 105,640 | 896 | 36,384 (34%) |
| ESP32 after | 976,794 | 108,272 | 2,800 | 44,032 (41%) |
| ESP32-S3 before | 435,794 | 246,656 | 880 | 36,368 (15%) |
| ESP32-S3 after | 862,046 | 123,920 | 2,512 | 43,728 (35%) |
| ESP32-C6 before | 372,738 | 362,636 | 800 | 26,384 (7%) |
| ESP32-C6 after | 847,444 | 216,692 | 2,688 | 28,432 (13%) |

On `main` as of #609 and Rust 1.100.1, CI measured the C6 at 904,454 bytes of
flash (427,594 before ESP-NOW), with a 212,584-byte stack region and a
29,280-byte deepest chain (14%); `scripts/footprint-budget.toml` holds the
board's limits. The table's C6 rows are from an older compiler.

The two Xtensa "after" rows were measured again on 2026-12-29, on `main` as of
#646, and the ESP32's now with its firmware-update path compiled in, as
`just stack-budget-esp32` builds it. So their flash is not strictly comparable
with the "before" rows, which are from this change's first base.
