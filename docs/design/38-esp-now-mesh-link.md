# 38: An ESP-NOW mesh link for the ESP32

**Status:** Proposed. Waiting for Ben to accept it. Once accepted, it is the
firmware-engineer's roadmap item F.6 (#65), built as the two PRs in §10.

**Scope:**

- **New:** `libs/espnow-link`, a `no_std` crate. It holds the on-air format,
  the peer table and an `EspNowLink<R>` that implements `LinkT` over a small
  `EspNowRadio` trait. It does not depend on `esp-radio`, so all of its logic
  runs under host tests.
- **Changed:** `bins/wayfinder-esp32`. It gets the `esp-radio` dependency,
  the Wi-Fi heap, the station-MAC override, an `EspNowRadio` impl over
  `esp_radio::esp_now`, and a `MeshLink::EspNow` variant. The interface stops
  being named `espnow(absent)`.
- **Not touched:** the `LinkT` trait, `wayfinder-link-utils`, the routing core,
  `wayfinder-embedded-driver`, the management API, `partitions.csv`, and
  every other board. ESP-NOW encryption stays off.

## 1. Motivation

The ESP32 runs the same router as every other board and serves the
management API, but it has no mesh medium. Its one interface is
`MeshLink::Absent` (`bins/wayfinder-esp32/src/link.rs`). #70 lists ESP-NOW as
the last item between this board and a working node.

ESP-NOW suits `LinkT` well (#65). It needs no connection or association. It
addresses peers by a 6-byte MAC, which is the same width as wayfinder's `Mac`.
It has a native broadcast address, so one OGM flood is one send.

## 2. What was measured

The numbers below come from a spike on `main` at `f96e3b07`, built with
`esp-cargo build --release`. The spike added `esp-radio` 1.0.0-beta.1
(`esp-now` feature), brought up a `WifiController`, took `esp_now()`, and ran
a receive-then-broadcast loop beside the driver. The spike was not committed.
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
- **Static RAM is the real cost**, and the stack pays it: 22.8 KB of new
  statics leave 83 KB of stack. `just stack-budget-esp32` checks percentages
  of that smaller stack, so it has to be run again on the real implementation
  (§8).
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
  fire-and-forget `LinkT`.

**Non-goals**

- **Talking to a non-ESP32 node over ESP-NOW.** ESP-NOW is a vendor action
  frame (OUI `18:fe:34`). A Linux host could inject it in monitor mode, but
  that is a separate carrier and a separate ticket. Until then an ESP-NOW
  segment holds only ESP32s, and the board reaches the rest of the mesh only
  through a second medium (#69, or a future ESP32-S3/C6).
- **ESP-NOW encryption (PMK/LMK).** Wayfinder offers authenticity and
  segregation, not confidentiality (root `CLAUDE.md`). Broadcast frames cannot
  be encrypted at all. Per-peer encryption would also cap the peer table at 6.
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
    /// Resolves when the radio's send callback fires.
    async fn send(&mut self, dst: [u8; 6], bytes: &[u8]) -> Result<(), RadioTxError>;
    /// The next received frame, copied into `buf`.
    async fn recv(&mut self, buf: &mut [u8; MAX_ESPNOW_LEN]) -> RadioRx;
    fn add_peer(&mut self, mac: [u8; 6]) -> Result<(), PeerError>;
    fn remove_peer(&mut self, mac: [u8; 6]);
}

pub struct RadioRx { pub src: [u8; 6], pub len: usize, pub rssi_dbm: i32 }
pub enum RadioTxError { NoAck, Other }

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

The board's `impl EspNowRadio` is roughly 60 lines over `EspNowSender`,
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
- **The magic and version bytes** exist because ESP-NOW is a popular hobby
  protocol: other devices on the same channel broadcast their own payloads,
  and without the tag those payloads would be parsed as mesh frames. They also
  set the migration rule for a format change (§6). A frame whose tag does not
  match is dropped with `trace!("drop: not a wayfinder frame")`.
- **The inner `src` must equal the ESP-NOW source address**, or the frame is
  dropped (`"drop: src mismatch"`). This is not a security boundary, since
  anyone can forge both. It catches a sender whose station MAC is not its mesh
  `Mac` (§4.3), which would otherwise make unicast replies silently fail.
- The inner header is reused (`wayfinder_link_utils::Framing::assemble_frame`
  and `decode_frame`) rather than derived from the ESP-NOW header. That costs
  12 bytes per frame (under 1% of the MTU), shares the encoder the other media
  use, and keeps `decode_frame` as the one place a `LinkFrame` is parsed. No
  `dst` filtering is done in the link: the router already drops unicast frames
  addressed to another node (`libs/wayfinder/src/lib.rs`, the
  `dst != self_ident` check).

### 4.3 Station MAC = mesh `Mac`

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

### 4.4 Peers and unicast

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
  The fallback is counted (§7).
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

Broadcast-only was considered and rejected (§8.1).

### 4.5 RAM: the Wi-Fi heap in `dram2`

The Wi-Fi blobs allocate from the global `esp-alloc` heap. `esp-radio`'s own
quick start sizes that heap at 64 KiB in reclaimed RAM plus 36 KiB.

- **Bump `esp-bootloader-esp-idf` from 0.5.0 to 0.6.0**, then add
  `esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 96 * 1024)`
  next to today's 32 KiB region. Version 0.5.0 enables
  `__esp_idf_bootloader` on `esp-hal-procmacros` 0.22, but `esp-hal` 1.2.1
  uses 0.23, so `ram(reclaimed)` fails to compile today ("requires the esp-idf
  bootloader"). Version 0.6.0 depends on 0.23. If the bump does not resolve,
  `#[unsafe(link_section = ".dram2_uninit")]` on the macro is equivalent; the
  spike used it.
- 96 KiB is `dram2_seg` (98,768 B) minus 2 KiB of slack. Statics and the
  stack keep the 192 KB they have today, less the 22.8 KB in §2.
- **Bound what the air can make the heap hold.** `esp-radio` boxes every
  received ESP-NOW payload in its callback, into a queue of 10 that drops the
  oldest. That is at most 10 × 1470 = 14.7 KB of heap, whatever a neighbour
  sends. The Wi-Fi driver's own receive buffers are set by `ControllerConfig`.
  The default (`dynamic_rx_buf_num: 32`, about 1.6 KB each) could pin 51 KB
  under a flood. The board sets `static_rx_buf_num: 6` and
  `dynamic_rx_buf_num: 12`, and transmit at `dynamic_tx_buf_num: 8`, since
  this link has one send in flight at a time. **An allocation failure here is
  `handle_alloc_error`, which resets the board, and a remote sender can reach
  it.** That is why these bounds are part of the design and not tuning. The
  HIL run in §9 measures the real peak.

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
2. Call `WifiController::new(WIFI, ControllerConfig { … §4.5 })`, then
   `esp_now()`, then `set_channel`, then check that `version()` is 2.
3. On any failure, the slot is `MeshLink::Absent`, with one `error!` naming
   the step. The board keeps serving the management API, so the failure can
   be read over `GetLogs`. A board that halts cannot be asked why it halted.
   One exception: `esp_now()` itself `expect`s on `esp_now_init`, so a
   failure there is a panic, which `esp-backtrace` reports. That is
   acceptable at bring-up.
4. The `wayfinder started` line reports `espnow = true` and the ESP-NOW
   version. `NAMES` becomes `["espnow"]`, removing the `(absent)` suffix in
   the same change, as `main.rs` asks.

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
  cancel-safe: `esp-radio`'s `SendFuture` must not be dropped before it
  completes, or the next send's status is read from the wrong callback. The
  driver awaits `send` to completion and never races it: `dispatch` runs only
  after the `select`'s futures are dropped
  (`libs/wayfinder-embedded-driver/src/lib.rs`, the comment above
  `dispatch(...)` in `run`). The board impl documents that it depends on
  this, and PR 2 adds a test in the driver that pins it, if none exists.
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
so mixed versions will share a channel for a long time.

The ESP-NOW protocol version is a separate matter. A v1 receiver drops
payloads over 250 bytes. Every board runs the same `esp-radio` blob, which
reports v2, and bring-up refuses to start the link on any other version
(§4.7). A mixed v1/v2 segment therefore never forms silently.

## 7. Observability

- `LinkMetrics.rssi_dbm` comes from `RxControlInfo.rssi`, clamped into `i16`.
  `quality` stays `None`, so the engine derives it from RSSI the way it does
  for other media that report only RSSI. No LQI mapping is invented.
- The link keeps four counters on its own struct: `unicast_unacked`,
  `peer_fallback_broadcast`, `rx_foreign` (wrong tag) and `rx_malformed`.
  Each also has a `trace!`. Surfacing them through the management API is an
  `add-metric` change to the routing core, which is out of this lane. So
  this design puts them where a later metric can read them and stops there.
  A follow-up issue is filed with the implementing PR.
- At bring-up, `info!` reports the heap's free bytes after the Wi-Fi init
  (`esp_alloc::HEAP.free()`). That is the number §9 asks Ben to read.

## 8. Alternatives considered

### 8.1 Broadcast-only

No peer table, and every frame goes to `ff:ff:ff:ff:ff:ff`. It is simpler,
and #65 suggests it as a first step. It is rejected because ESP-NOW unicast
is what gives MAC-layer ACK and retries, and that is the main reliability
advantage this medium has over the LoRa links. Broadcast-only would discard
it for about 60 lines of LRU code that is easy to test on the host.

### 8.2 Fragmenting at the v1 MTU (250 bytes) with `wayfinder-link-utils`

This would interoperate with v1 devices, but no v1 device runs wayfinder.
A 512-byte frame would become 3 transmissions with no per-fragment ACK on
broadcast, so losing any one loses the frame. The `Reassembler` (4 × 512 B)
and its malformed-fragment surface would also come back. v2 makes this
unnecessary.

### 8.3 Deriving `dst`/`src` from the ESP-NOW header

This would save 12 bytes per frame (under 1%). It would also need a second
frame encoder beside `Framing`, and it would make a station-MAC mismatch
undetectable instead of a counted drop.

### 8.4 An `esp-radio` dependency inside `libs/espnow-link`

Rejected in §4.1: it forces chip-feature forwarding through a library, and
the logic could then no longer be tested on the host.

### 8.5 Spending the 192 KB on the Wi-Fi heap

Rejected because `dram2` is free and holds 96 KB (§4.5). Spending the 192 KB
would take that heap out of the stack the gate measures.

## 9. Evidence plan

**Off the board** (the implementing PRs):

- Host tests in `libs/espnow-link`, red first: round-trip a frame; reject a
  wrong tag, a runt, an unknown version, and `src` ≠ ESP-NOW source; refuse
  an oversized send with `BufferFull`; the LRU adds a peer on the first
  unicast and evicts the least recently used one at capacity; fall back to
  broadcast on a `PeerError`; report `NoAck` as `Ok` and count it; take RSSI
  into `LinkMetrics`; send broadcast without registering a peer.
- Fuzz the receive path.
- `just build-esp32`, `just clippy-esp32` and `just stack-budget-esp32`, with
  flash and statics quoted before and after against §2.

**On a board** (Ben, two ESP32 dev boards, one channel):

1. Flash both. Check that each `wayfinder started` line has `espnow = true`
   and version 2, and that the free heap after Wi-Fi init is at least 16 KiB.
2. Over `wayfinderctl --serial`, each node's link-quality table shows the
   other within three Trickle intervals, with an RSSI.
3. `wayfinderctl --serial … ping <other node's mac>` gets replies, which
   proves a unicast in each direction. `unicast_unacked` stays near 0 at a
   metre apart.
4. Flood test: a third ESP32 broadcasts junk ESP-NOW frames at full rate for
   a minute. Neither node resets, `rx_foreign` rises, and the free heap stays
   above zero.

## 10. Implementation order

1. **`feat(espnow-link): an esp-now link core, host-tested`**: the crate,
   tests, a fuzz target, and a root workspace member line. No board changes.
2. **`feat(esp32): route over esp-now`**: the board half (§4.3–§4.7). This
   one needs a HIL run.

## 11. Open decisions for Ben

1. **Accept ESP-NOW v2 as required** (§4.2, §6). Recommended: yes. The
   alternative is §8.2.
2. **The channel constant** (§4.6): channel 1, or another one the lab's
   Wi-Fi does not use. Recommended: 1, changed later through #14.
3. **The crate name `espnow-link`**, alongside `lora-link`. Recommended as
   written.

## 12. Key file map

- `bins/wayfinder-esp32/src/link.rs`: the `MeshLink::EspNow` variant and the
  `EspNowRadio` impl over `esp_radio::esp_now`.
- `bins/wayfinder-esp32/src/main.rs`: the heap (line 162), the MAC override
  and Wi-Fi bring-up before `Driver::init_with_capacities` (line 245),
  `NAMES` (line 133), and the `wayfinder started` fields (line 279).
- `bins/wayfinder-esp32/Cargo.toml`: `esp-radio` (`esp32`, `esp-now`,
  `unstable`), `esp-rtos`'s `esp-radio` feature, and
  `esp-bootloader-esp-idf` 0.6.
- `libs/espnow-link/src/lib.rs`: new (§4.1, §4.2, §4.4).
- `libs/wayfinder-link-utils/src/framing.rs`: `Framing::assemble_frame` and
  `decode_frame`, reused and unchanged.
- `libs/lora-link/src/link.rs`: the shape to copy for a chip-free `LinkT`.
- Root `CLAUDE.md`: the ESP32 paragraph ("has no mesh medium yet") and the
  radio-drivers map get updated in PR 2.
- `esp-radio` 1.0.0-beta.1 `src/esp_now/mod.rs`: `RECEIVE_QUEUE_SIZE` (10),
  `SendFuture`'s drop rule, and `ReceivedData`'s `Box`.
