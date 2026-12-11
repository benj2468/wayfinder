# 46 — End-to-end delivery reports: a data-plane signal for the router

**Status:** Proposed. Roadmap 2.1 (ml lane). §9 has five decisions for Ben, each
with a recommendation. No Rust until the doc is accepted. The Rust is the
routing and security engineers' (roadmap R.2). The ml lane builds the sim and
model halves (§7); the sim reference ships with this doc
(`sim/src/wayfinder_sim/delivery.py`, `sim/scenarios/delivery_reports.py`).

**Scope:**
- `libs/batman/src/wire.rs`: two new packet types, `UnicastTracked` (0x0f) and
  `DeliveryReport` (0x10) (§3.1, §3.3).
- `libs/batman/src/engine.rs`: relay `UnicastTracked` in `handle_unicast`, and
  route `DeliveryReport` through `handle_credential_control` (§3.7). Phase 2
  only: a `(dest, neighbour) → u8` factor map read by `select_path` (§3.6).
- `libs/wayfinder`: a new `delivery.rs` holding both ledgers and building both
  frames (§3.2–§3.4, §3.7), the packet-type gates (§3.7), and one constructor
  argument, the node's boot epoch (§3.1).
- `bins/wayfinder-tap`: a boot-counter file bound to the node's identity, read,
  advanced and written before the router is built (§3.1). The tick driver and
  `wayfinder-py` take the epoch from their caller. No board takes a counter or
  a flash region: every board today is a relay with no local egress (§3.1).
- Every `define_profile!` call, because the two new capacity fields
  (`MAX_TRACKED_DESTS`, `MAX_REPORTING_SOURCES`) have no default
  (`libs/interfaces/src/lib.rs`): the boards' `libs/wayfinder-nrf/src/lib.rs`
  and the `main.rs` of `bins/wayfinder-stm32f411`, `bins/wayfinder-wl55jc` and
  `bins/wayfinder-esp32`, all set to 0; and the host and test profiles
  (`libs/wayfinder/src/lib.rs`, `router_ops.rs`, `capacity_tests.rs`,
  `libs/wayfinder-driver/src/driver.rs`,
  `libs/wayfinder-embedded-driver/src/lib.rs`). The ESP32's is checked only by
  `just build-esp32`, which CI does not run (§9.4).
- `libs/wayfinder/src/auth/pairwise.rs`: the data and report tags, both
  `wayfinder_auth::frame_tag` under the existing pairwise key (§3.1, §3.3).
- `libs/wayfinder-driver-core`: `RequiredProof` for the two types, and the
  oversize check in `plan_dispatch` (§3.7, §4.1).
- `libs/wayfinder-alarm`: two `AlarmKind`s (§5).
- `libs/wayfinder-py`: one read-only binding for the ledger (§7).
- `libs/wayfinder-shark`, `sim/src/wayfinder_sim/forge.py`,
  `sim/src/wayfinder_sim/insider.py`: the two packet types.

**Not touched:** the OGM and its TVLVs (what a node advertises changes only
through what it selects, §3.6), Trickle, path ageing, the next-hop proof (design 36), link symmetry and
OgmEcho (designs 30 and 41), the hop-by-hop directed trailer, multicast, and
the `LinkT`/`FrameIo` surface.

## 1. Motivation

Every input to BATMAN's path choice comes from OGMs: TQ, the learned interval,
keep-alives, the proof. A relay that forwards OGMs and drops data therefore looks
perfect. `sim/scenarios/selective_forwarding.py` (12-radio authenticated field
grid, team → HQ at 10 pkt/s, the relay carrying it captured at t = 40 s, seeds
0–9, `main` at `6dc5285`):

| behaviour | delivered after onset (median / worst / best) | TQ before → after |
|---|---|---|
| honest | 0.998 / 0.993 / 1.000 | 157.4 → 157.0 |
| grayhole (drops 50%) | 0.508 / 0.479 / 0.633 | 157.4 → 156.7 |
| selective forwarding | 0.000 / 0.000 / 0.384 | 157.4 → 156.9 |
| blackhole (silent) | 0.958 / 0.914 / 0.973 | 157.4 → 156.7 |

The blackhole is routed around in 1.3–5.0 s, so on every seed an honest
detour exists. The selective forwarder keeps the route at the same TQ until
the run ends. The red-team battery records this as a GAP (#290, design 09
§8.14), and roadmap 2.1 is where it is to be closed: *no model can catch a
selective forwarder from OGM-only features*. The ML next-hop model
(`ml/README.md`) has the same blind spot, because every feature it reads comes
from the same OGM state.

Design 36 closes the **outsider** version (a keyless wormhole that swallows
data) with a per-hop count authenticated by the pairwise key. It cannot close
the **insider** version: a captured member holds real keys, so it can answer a
proof with any count it likes. Only the destination knows what arrived. That
is the signal this design adds.

## 2. Goals and non-goals

Goals:
- A source learns, per destination and per first hop, what share of the
  data it sent actually arrived, within seconds, from evidence the relays
  cannot forge on an authenticated mesh.
- That ratio is state in `CentralRouter` (root `CLAUDE.md`, *metrics are
  first-class*), exposed to operators, to the alarm board and to the ML
  feature set.
- Phase 2 (§3.6, decision §9.2): the ratio lowers the path's rank in this
  node's own selection, so the source moves off a first hop whose data does
  not arrive.

Non-goals:
- **Locating the attacker.** A source learns that data sent via neighbour N
  to D did not arrive. It does not learn which hop beyond N dropped it.
- **Routing around a dropper that every first hop leads to.** The source
  controls only its first hop (§4.4).
- **Payload confidentiality or per-frame acknowledgement.** Reports are
  aggregate and periodic. No frame is retransmitted.
- Multicast and broadcast data. They have no single destination to report
  back. A later doc can extend this to design 17's per-listener frames.
- An open mesh as an *attack* defence. With no keys nothing is
  authenticated (§4.2). On an open mesh the signal is for operators and
  accidental loss only.

## 3. Design

The design rests on one invariant, which every rule below exists to keep:

> **A "received" verdict at the source means the destination verified that
> exact frame.** The destination counts a frame only when its end-to-end data
> tag verifies (§3.1); it reports only what it counted, under a tag bound to
> the frame's `(epoch, seqno)` (§3.3); an `(epoch, seqno)` pair is never
> reused under one pairwise key; and the epoch only increases, so a
> destination that holds a row for the source can tell a replay from an older
> boot (§3.1; the one exception, a host whose counter file is lost, restarts at
> a random value, and §3.1 states what that costs). Everything
> else a relay can do (drop, delay, rewrite, replay) can only turn a verdict
> into "lost".

### 3.1 The tracked unicast header

A tracked data frame needs a source, a sequence number that names it, and a
tag only the two endpoints can make. The current unicast header has none of
these (`BatmanUnicastPacket`: type, version, ttl, dest).

```
UnicastTracked (0x0f), 31 bytes, then the payload
  packet_type u8       = 0x0f
  version     u8       = BATMAN_VERSION
  ttl         u8       byte 2, as in Unicast: relays decrement it in place
  dest        Mac      the final destination
  orig        Mac      the source node
  epoch       u32      big-endian, the source's boot epoch (below)
  seqno       u32      big-endian, per (orig, dest) row within the epoch (below)
  tag         [u8; 8]  end-to-end data tag (below)
```

1 + 1 + 1 + 6 + 6 + 4 + 4 + 8 = 31 bytes, 22 more than `Unicast` (9 bytes):
12.4% of a 178-byte rylr998 fragment (`FRAG_PAYLOAD`, `libs/rylr998/src/frag.rs`). It is routed exactly like `Unicast`: `handle_unicast` matches both
types, and a relay changes only `ttl`. It is a separate type rather than a
version bump of `Unicast`, so the two can be parsed side by side during an
upgrade (§9.1).

**Data tag.** `tag = frame_tag(K_SD, (epoch << 32) | seqno, "wf-dt" ‖
version ‖ orig ‖ dest, payload)[..8]`. `frame_tag` is
`wayfinder_auth::frame_tag` (`libs/wayfinder-auth/src/pairwise.rs`: keyed
BLAKE2s, length-prefixed context), so this is no new construction. `K_SD` is
the pairwise key the two endpoints already derive from each other's
certificates; `OgmAuth::cache_neighbor` caches it for every originator whose
OGM verified, not only one-hop neighbours. The context carries `orig`, so an
`S→D` tag never verifies as a `D→S` one (the reflection `frame_tag`'s doc warns
of), and the domain string separates it from the directed-frame tag, the proof
response and the report tag (§3.3), the same separation `auth/mod.rs`
documents. The `ttl` is left out because relays decrement it. Only the two
endpoints compute it: one BLAKE2s pass over the payload at the source and one
at the destination, none at a relay.

The tag is the full 16-byte `frame_tag` truncated to 8 bytes, to keep the
header within 22 bytes of `Unicast`. A forgery is an online guess at 2⁻⁶⁴, each
guess a multi-hop frame to the destination, and the same reasoning as
design 27's 8-byte ICV option (#221). The report keeps the full 16 bytes,
because it is rare (§3.3) and it is the frame whose forgery would matter
most. On an open mesh both tags are zero and ignored.

**Comparing the truncated tag.** `verify_frame_tag` compares a whole
`[u8; TAG_LEN]`, so the data tag needs its own check:
`verify_data_tag` recomputes the 16-byte `frame_tag` and compares its first 8
bytes with the received 8 using `subtle::ConstantTimeEq` on the two `[u8; 8]`
arrays, never `==` on a slice, the same treatment #221 gives design 27's
8-byte ICV. Test 5c (§4.5) pins vectors for both contexts.

**The destination counts only a frame whose tag verifies.** A frame that fails
is delivered or dropped exactly as an untracked unicast is today, but it never
touches the receiver ledger: it does not create a row, set a bit or move
`highest`. So a relay that forwards a header-only or junk-payload frame under
a real `(orig, seqno)` earns no "received", and an off-path member that
injects a far-ahead `seqno` moves nothing.

**Epoch.** `K_SD` is static for the life of the two certificates, and a
sequence number kept in RAM restarts at a reboot. Without more, `(seqno)`
would repeat under one key, and a frame or report recorded in one boot would
verify in the next (§4.2). The epoch makes `(epoch, seqno)` unique per key
*and ordered*, so the destination never has to guess which of two epochs is
the live one:

- **`epoch` is the source's boot counter**, a `u32` that increases by at least
  one at every boot and is persisted (below). It is router-wide, not per row,
  and needs no key, so it is the same on an open mesh.
- **`seqno` never repeats within an epoch for one destination.** Each row
  counts up from where it starts, and never wraps: at 2³² frames in one boot
  (14 years at 10 pkt/s) the source stops tracking until it reboots, and the
  metric says so (§4.4). A row created for a destination, including one
  re-created after eviction, starts at the router's `seqno_floor`: the
  highest `next_seqno` of any row evicted this boot. A destination's earlier
  row was evicted, so its last seqno is at or below the floor, and the new
  row never reuses one.
- **The boot counter is read, advanced and durably written by the shell
  before it constructs the router**, which takes it as `boot_epoch:
  Option<u32>`. It is used only after the write has completed: a crash between
  the write and its use skips a value, which is harmless, and nothing ever
  reuses one. A shell writes it only when `delivery_reports` is on, so a node
  that does not track pays nothing. `None` means the node sends no tracked
  frames of its own; it still relays them, and still counts and reports on
  frames addressed to it. The metric of §5 says so, so the operator knows its
  own traffic is unwatched.
- **The counter is bound to the identity, and fails closed.** Write-then-use
  covers a crash, not a store that is lost while the identity survives (a
  restored backup, a recreated volume, a deleted file). A counter that went
  backwards would reuse epochs under the same `K_SD`, and recorded reports for
  them would verify again. So the stored record is `(identity public key,
  value)`, and at startup the shell:
  1. finds a record bound to this identity's key: it writes `value + 1`, and
     uses it once the write completes;
  2. finds a record it cannot read, or one bound to another key: it passes
     `None` and raises `AlarmKind::DeliveryEpochLost` (§5). It never starts
     again from 0. The record is left as it is for the operator to look at;
     the way back is a new identity, which changes every `K_SD`, so no old
     epoch can be reused under it;
  3. finds no record: this is a **first boot** for the counter, and what it
     starts at depends on whether a lost record can be told apart from one
     that never existed:
     - If the node minted its identity in this same boot
       (`wayfinder-tap`'s generated management seed, or a board's
       `load_or_init_record` reporting a fresh mint), no earlier epoch can
       exist under this key. It starts at 1.
     - Otherwise (a host whose seed an operator provisioned), the shell cannot
       tell a first boot from a deleted file, and failing closed here would
       fail every new deployment. It starts at a uniformly random value in
       `[1, 2³¹)` and logs at `info!` that the counter was created. An earlier
       run under this key used a contiguous run of values from its own random
       or unit start, so the two overlap with probability about `(boots before
       + boots after) / 2³¹`: 10⁻⁵ for 10,000 boots each. If they do not
       overlap, no epoch is reused. If the new start is *below* an epoch a
       destination still holds a row for, that destination refuses the live
       frames as older until the row is released (§3.3), which reads as lost
       on every first hop: the safe direction, and it is visible.

       **That 120 s holds only with no attacker.** With a random start under
       a random (or unit) old start, the new run lands *below* the old run's
       epochs about half the time. Then every recording of the old run's
       frames to a destination names a *newer* epoch than the live source. A
       member holding one replays it, the row resets to the old epoch at once
       (§3.3, "Epoch"), and the live frames are refused as older again, while
       the source is sending. Replayed forward, and re-created after each
       release, the recording holds that row the way §4.4's replay bound
       says: sustained, for as long as the member keeps replaying. The cost is
       a sustained false "lost" on every first hop of a source that did
       nothing wrong, to every destination the member holds a recording for.
       No alarm fires, because nothing distinguishes this boot from a first
       one. The way out is a new identity, which changes every `K_SD`. This
       is the price of not failing closed on a provisioned host; §9.3 puts it
       in front of Ben, and §8.K is why a wall-clock start does not remove it.
- **Where the counter lives.**
  - A host (`wayfinder-tap`): a small file beside `runtime_state_path`,
    written through `wayfinder-storage`'s `FileStore` (atomic rename).
  - The tick driver and the sim: the caller passes it, and the sim's node
    reboot advances it.
  - **A board today: nowhere.** Every board in the tree is a radio relay with
    no local egress (`wayfinder-embedded-driver`: "there is no local host
    device"), so it never originates tracked data and is never the
    destination of any. Its shell passes `boot_epoch: None`, its capacity
    profile sets `MAX_TRACKED_DESTS` and `MAX_REPORTING_SOURCES` to 0, and it
    takes no flash region. A relay forwards both packet types with no ledger
    state (§3.7). On the WL55 that saves the ~700 bytes of statics the rows
    and factor map would cost (#75).
  - **Code on a board, not only statics.** `boot_epoch: None` is a runtime
    value, so on its own it would leave the ledgers, the report builder and
    `verify_data_tag` linked into every board image. So every ledger path is
    behind a branch on the profile's const capacity (`if MAX_TRACKED_DESTS == 0`
    / `MAX_REPORTING_SOURCES == 0`), which LTO folds away. What a board keeps is
    the relay arms only: `handle_unicast` matching 0x0f, and 0x10 through
    `handle_credential_control`. The implementing PR quotes `.text + .rodata`
    at `--release` before and after for `wayfinder-wl55jc` and
    `wayfinder-stm32f411`; the WL55 has no flash to spare (#75, design 28).
  - **A board that gains local egress** (the ESP32 under #70 is the likely
    first) needs a counter primitive, because an A/B `FlashStore` write per
    boot erases a page every boot. That is a `MonotonicCounter` in
    `wayfinder-storage`: an append-only log in its own flash region, its first
    unit holding the identity binding, then one program unit per boot and
    one page erase per page of units. The unit is per part, not one
    constant:

    | part | erase page | program unit | boots per page | endurance per page | reset loop every 5 s |
    |---|---|---|---|---|---|
    | nRF52840 | 4 KiB | 32-bit word | 1,024 | 10,000 cycles: ~10⁷ boots | ~1.6 years |
    | STM32WL55 | 2 KiB | 64-bit double-word (ECC, one program per erase) | 256 | 10,000 cycles: ~2.6×10⁶ boots | ~5 months |
    | STM32F411 | 16 KiB smallest sector | n/a | n/a | no durable store; `build.rs` refuses one | n/a |
    | ESP32 | 4 KiB sector (SPI NOR) | 32-bit word | 1,024 | per the module's flash part | |

    The region is a second one beside `DURABLE_STORE` in `memory.x` (or a
    partition in the ESP32's `partitions.csv`), and
    `libs/wayfinder-memory-layout`'s `build.rs` check (whole erase pages, no
    overlap with `FLASH` or the identity store, inside the part) learns to
    check it. That work is not part of this design's build order; it comes
    with the first board that originates data, under its own issue.

- **Why a persisted counter and not a random per-boot value.** A random epoch
  needs no flash, but the destination cannot tell a new random epoch from an
  old one recorded and replayed, so a replayed old frame could take over its
  row (§8, alternatives I and J). A counter that only increases lets the
  destination refuse every older epoch outright. The same counter would also
  close the reboot replay `auth/pairwise.rs` documents for the directed
  counter, which it says needs "a per-boot epoch"; that is a separate change
  and not part of this design.

**All or nothing.** A source with tracking on sends *every* unicast data frame
as `UnicastTracked`. If only some frames were tracked, an insider could tell
them apart by type and drop only the untracked ones. Tracking is one
mesh-wide setting (`delivery_reports: bool` in the router config, default off
until Phase 1 is measured), not a per-flow choice. A frame to a destination
whose `K_SD` the source does not hold is still sent tracked, with a zero tag;
the destination cannot verify it and does not count it, so it reads as lost
(§4.4).

### 3.2 The source ledger

`CentralRouter` keeps up to `MAX_TRACKED_DESTS` rows (capacity-profile
constant: 16 on a host, 0 on every board today, §3.1), one per destination
it is sending to, least-recently-sent evicted:

```
dest            Mac
row_start       u32          the row's first seqno (§3.1, `seqno_floor`)
next_seqno      u32
first_hops      [Mac; 4]     the first hops this row has used, one per slot
sent_ring       [u2; 64]     per seqno of the last 64: its first_hops slot
judged          u64          per seqno of the last 64: judged yet
group_last_ms   [u32; 8]     send time of the *last* seqno sent into each group of 8
gap_ms          u32          EWMA of this row's inter-send gap (weight 1/8)
per slot ×4:    ratio u8 (0..=255 = 0..1, 255 also "unknown"),
                window_n u8, window_rx u8, judged u16, last_fold_ms u32,
                alarmed bool
```

That is 6 + 4 + 4 + 24 + 16 + 8 + 32 + 4 + 4×10 = 138 bytes per row, so a
host's 16 rows cost 2,208 bytes; a board has none (§3.1). The router adds
`boot_epoch` and `seqno_floor` once (8 bytes). The epoch is router-wide, so a
row has none of its own.


`handle_local` already resolves the next hop before building the header. It
now also takes `seqno = row.next_seqno++`, records the first hop's slot in
`sent_ring[seqno % 64]`, clears its `judged` bit and sets
`group_last_ms[(seqno / 8) % 8] = now`. A frame dropped before a next hop is
chosen (no route) takes no seqno and is not tracked.

### 3.3 The report

The destination keeps up to `MAX_REPORTING_SOURCES` rows (32 on a host, 0 on
every board today, §3.1), one per source it is receiving from:

```
orig               Mac
epoch              u32   the source's boot epoch this row counts
highest            u32   highest seqno counted (plain comparison, §3.1: no wrap)
bitmap             u64   bit i set = seqno (highest - i) counted
since_report       u8    frames counted since the last report
first_unreported_ms u32  when the oldest of those arrived
last_advanced_ms   u32   when `highest` last advanced
gap_ms             u32   EWMA of the inter-arrival gap (weight 1/8)
```

That is 6 + 4 + 4 + 8 + 1 + 4 + 4 + 4 = 35 bytes per row. Rules:

- **A row is created only by a frame whose data tag verifies** (§3.1).
  A spoofed `orig` cannot verify, so it can neither create a row nor displace
  one.
- **A row is protected from eviction only while `highest` has advanced
  within its last report period.** Only a frame above `highest` advances it,
  and within a row the live source created, only the live source can send
  one (below, "Window"). Setting a bit behind `highest`, which a replayed
  frame can do, does not protect a row. A newcomer that finds every row
  protected is not counted, and reads as lost at its source (the safe
  direction). Otherwise it evicts the least-recently-advanced row.
- **A row whose `highest` has not advanced for `REPORT_MAX_MS` (120 s) is
  released**, once any report it owes has gone out. A quiet source holds
  nothing, and a source whose epoch went backwards (§3.1, a lost host
  counter) has its live frames refused only until then: its next frame
  creates a fresh row at its new epoch. A source slower than one frame per
  120 s gets a fresh row per frame, which still reports each frame once the
  period has passed.
- **Epoch.** A verified frame of a *newer* epoch than the row's is the
  source's reboot: the row resets to it (`highest` = its seqno, bitmap = its
  bit) at once. One of an *older* epoch is a replay from a previous boot: it
  is refused and counted (§5), and the row is untouched. There is nothing to
  wait for and nothing to guess, because only the source can make a verified
  frame and its epochs only increase (§3.1).
- **Window.** Within the row's epoch, a verified seqno above `highest` (plain
  comparison) advances it, shifting the bitmap; one at or below sets its bit
  if it is within the 64, and anything older changes nothing. Seqnos only
  increase within an epoch, so in a row the live source created a replayed
  frame is always behind and can never move `highest`. The exception is a
  row a replay created, at a destination that held none for that source: the
  replayer can then advance it with later frames of the same recording, in
  order. That is the one way a replay holds a row; a release does not end it, since the recording can create the row again (§4.4). In a
  row the live source created, a jump is the source's own: the frames in between
  were lost, or (a row the source re-created at `seqno_floor`) were never
  sent to this destination, and the source ignores bits for seqnos it does not
  hold (§3.3, "Replay").
- **When to report.** When `REPORT_EVERY_FRAMES` (16) frames have been counted
  since the last report, or when the report period has passed since
  `first_unreported_ms`. The period is
  `clamp(PERIOD_GAPS × gap_ms, REPORT_MIN_MS, REPORT_MAX_MS)` = `clamp(4 ×
  gap, 2 s, 120 s)`. Never with nothing new counted, so a source that stops
  sending stops receiving reports.

```
DeliveryReport (0x10), 47 bytes
  packet_type u8   = 0x10
  version     u8
  ttl         u8       byte 2
  dest        Mac      the data's source, which this report is routed to
  orig        Mac      the data's destination, which sends the report
  epoch       u32      big-endian, the epoch `highest` belongs to
  highest     u32      big-endian
  bitmap      u64      big-endian
  tag         [u8; 16] end-to-end report tag
```

1 + 1 + 1 + 6 + 6 + 4 + 4 + 8 + 16 = 47 bytes.

`tag = frame_tag(K_SD, (epoch << 32) | highest, "wf-dr" ‖ version ‖ orig ‖
dest, bitmap)`, the full 16 bytes, compared with `verify_frame_tag` in
constant time. On an authenticated mesh the report also carries the normal
hop-by-hop directed trailer (24 bytes), like any directed frame, so it is
71 bytes on the air per hop.

**Replay.** A report is bound to `(epoch, highest)`. The source refuses, and
counts (§5), a report whose epoch is not its own `boot_epoch` (one recorded
before a reboot), and one whose `highest` is at or ahead of the row's
`next_seqno`. It applies a report's bits only to seqnos in
`[row_start, next_seqno)` that are still in the ring, so a report recorded
for an earlier row to the same destination this boot covers nothing. Within a
row, each seqno is judged once (§3.4), so a replayed report either covers
seqnos already judged, which changes nothing, or is a genuine late report.

### 3.4 Judging

The source judges each seqno once, at the first of:

1. **A report with a valid tag that covers it**: received if its bit is set,
   lost if not.
2. **Its group's timeout**: still unjudged `timeout` after the *last* send into
   its group of 8, `timeout = 2 × period + 1 s` with `period` computed as in
   §3.3 from the row's own `gap_ms`. Lost. Timing a group from its last frame
   errs late, never early: no frame is past its deadline before a report could
   have covered it, at any rate. The report's worst case is one period after
   the frame arrives plus the trip back; the second period absorbs a
   destination whose inter-arrival gap runs up to twice the source's
   inter-send gap (loss up to 50%), and the 1 s covers the trip.
3. **Leaving the ring**: when `seqno + 64` is sent and `seqno` is still
   unjudged. Lost. A report's bitmap covers 64 seqnos, so nothing older could
   be covered anyway. It bounds an honest flow: verdicts stay correct while
   `rate × (report trip + 16 / rate) < 64`, that is, `rate × trip < 48` (48
   pkt/s at a 1 s round trip). Above that, honest frames are judged lost here.
   Counting them "unknown" instead would let an insider that drops every report
   go unjudged at high rates, so the ring judges them lost and the limit is
   stated.

The timeout rule is what makes the signal hard to evade. An insider that
drops the data, the reports or both produces the same verdict: lost. It
cannot produce a "received" (§3, the invariant). The verdict lands on the
*forward* first hop, which a report-path insider need not be on, so a lost
verdict says "the data via N, or its reports back, did not arrive", not "N
dropped it" (§4.2).

Verdicts accumulate per first-hop slot. Each `MIN_JUDGED` (8) fold into the
slot's ratio, `ratio ← decayed/2 + window/2`, where `decayed` is the previous
ratio moved toward "unknown" (1.0) with a 60 s half-life
(`RATIO_HALF_LIFE_MS`) for the time since the last fold. That keeps an old
verdict from following a neighbour forever once traffic stops flowing through
it (§4.3). An unknown ratio reads as 1.0 everywhere it is used.

**How long detection takes.** About `timeout` + one group's span + one more
window, because the EWMA needs a second bad window to fall from 1.0 below 0.5.
At 10 pkt/s that is 5 + 0.7 + 0.8 = 6.5 s, which is what §3.5 measures. At
1 pkt/s it is 9 + 7 + 8 ≈ 24 s; at one frame per 20 s, 161 + 140 + 160 s,
about 8 min.

### 3.5 What the sim reference says

`sim/src/wayfinder_sim/delivery.py` replays §3.2–§3.4 over the simulator's
per-packet traces (`Flow.sent`, `Flow.hops` for each packet's first hop,
`Flow.received`), and `sim/scenarios/delivery_reports.py` produces every
number below (`uv run --group sim python sim/scenarios/delivery_reports.py`,
about 2.5 min). It is deterministic per seed, and `sim/tests/test_delivery.py`
pins its rules. It assumes a lossless report path with a 0.2 s trip. A lost
report can only turn a verdict into "lost", so *detection* would be no
slower. The honest-field result below (no alarm on the fields that delivered
≥ 90%) is the one that leans on the assumption: a lossy or adversarial return
path would lower those ratios, and §4.2's report-path insider lowers them on
purpose. The Phase 2 sweep (§9.2) runs with reports carried over the
simulated reverse route.

**The simulator's insider only drops.** It does not forward header-only or
junk frames and does not replay reports, so these numbers say nothing about
those evasions. The tags of §3.1 and §3.3 are what refuse them, tests 5 and
5b (§4.5) are where that is checked, and §7.4 adds both to the red-team
battery.

- **Captured relay, `selective_forwarding.py`, seeds 0–9.** The selective
  forwarder was flagged 3.7–6.5 s after onset on 9 seeds, and 11.3 s on seed
  4, where traffic had been split across first hops. The grayhole (50%) was
  flagged after 3.5–9.3 s, the blackhole after 3.3–6.5 s on 9 seeds (seed 9
  had already been routed around). No alarm was raised against any other
  first hop in the 40 runs, and none in the 10 honest runs (about 1,000
  windows).
- **Honest drawn fields, `reroute_sweep.py`'s `RANGES` and flow pick,
  seeds 0–39** (39 usable fields, 5 pkt/s from 20 s to 100 s, adverts only,
  nothing failed). 178 of 1,901 windows (9.4%), on 22 fields, fell below 0.5,
  and the alarm rose on 16 fields. Of the 16 fields that delivered ≥ 90%
  overall, two had one low window each and none was alarmed. The alarmed
  fields delivered 17–89%: real loss, mostly the marginal-link pattern of
  #227 and seed 1's two-node loop (#223, #289).

So the signal does what it should on an attack. On an honest field it reports
the truth, which includes accidental loss. That is useful (§5), but it is the
reason §3.6 is a separate decision.

### 3.6 Phase 2: rank by it, locally

**Decision: the factor applies in `select_path` only.** `effective_tq` is
unchanged, and `next_hop_unproven_ok` keeps using it. The OGM re-flood keeps
taking its TQ from `effective_tq` of the path `select_path` returns
(`engine.rs`, `outbound_ogm.tq = computed_tq.min(via_tq)`), so **what this
node advertises follows its factored selection**: when the factor moves it
off a path, it advertises the undiscounted TQ of the path it now uses.

The alternative was to fold the factor into `effective_tq` itself, which
would advertise one node's verdict about its own flows to every node
downstream as a lower TQ to `dest`. That is the wrong scope, for three
reasons:
- The verdict is about *this node's* flows. A downstream node sending to
  `dest` has its own ledger and its own first hops; if its data is also lost,
  its ledger says so.
- It would let one node's traffic pattern move a whole subtree's routes, and
  §4.3's oscillation argument would have to be mesh-wide: verdicts feeding
  OGMs feeding other nodes' selections feeding their verdicts.
- Following the selection advertises the TQ of the path the node actually
  forwards on, which is the honest number, and it is what design 29 (#120)
  made the re-flood do. A second, unfactored selection just for the re-flood
  would advertise a path the node does not use, which is what #120 removed.

**Not when two or more first hops are all bad.** The factor is not applied
for a destination when **at least two distinct first hops each have
≥ `MIN_JUDGED` verdicts in their current ratio, and every one of them reads
below the alarm threshold (0.5)**. The paths then rank by `effective_tq`
alone. Loss through two different first hops is not a first-hop problem: it
is a dropper past both (§4.4), or a destination that is not counting (§4.4,
receiver capacity). Demoting every path in turn would only churn the route,
and a rank of zero everywhere would leave the order to tie-breaking.

The two-hop minimum is what lets the rule coexist with the case Phase 2
exists for. A source normally has verdicts for one first hop only, the one
it is sending through. When that hop is the selective forwarder, it is the
only hop with a verdict; with a rule over "every hop that has a verdict" it
would be vacuously all-bad and the route would never move. Under the
two-hop minimum the factor applies, the route moves to another first hop,
and only if that one also reads bad once it has `MIN_JUDGED` verdicts does
the rule return the order to `effective_tq`. That costs one detour's worth
of verdicts when the loss really is past every first hop, and then the
route settles. A ratio decays toward unknown with the 60 s half-life (§3.4),
so a hop that stops being used leaves the rule's count once it rises past
0.5, and the source probes it again about once per half-life (§4.3).


`next_hop_unproven_ok` ranks certificate-plane traffic, which is not tracked,
so a data verdict says nothing about it.

**The factor lives in the engine, keyed by `(dest, neighbour)`, outside
`NeighborStats`.** The engine gains
`delivery: FnvIndexMap<(Mac, Mac), u8, MAX_DELIVERY_FACTORS>`
(`MAX_DELIVERY_FACTORS = 4 × MAX_TRACKED_DESTS`, one per ledger slot), written
by `CentralRouter` through `BatmanEngine::set_delivery(dest, neighbour,
factor)` whenever a slot's ratio changes, and removed when it returns to
unknown or the ledger row is evicted. It is the shape of `proven`: router
judges, engine holds the value, and the value does not live in a path record.
So a path that ages out and is relearned, or is evicted from a full four-path
table (#230), comes back under the same factor. A discounted relay cannot
reset its verdict by going quiet for one ageing budget. Only the source's own
ledger eviction clears it, which happens when the source stops sending to that
destination, and then the route to it no longer matters.

`select_path` ranks by:

```
effective_tq(now, p) * delivery.get(&(dest, p.neighbor_ident)).unwrap_or(255) / 255
```

(subject to the two-hop rule above).

It is a read-time overlay like the keep-alive zeroing, so `last_tq` is never
mutated and the factor heals when the ratio does. Since `select_path` is also
what forwards transit traffic, a source's verdict about `(D, N)` moves the
traffic it relays toward D as well as its own. That is intended: the
verdict is about whether data to D survives N, whoever's data it is. It
applies only on an authenticated mesh (`require_proof`), for the reason in
§4.2.

On the captured grid this turns a selective forwarder's 157 into 0 within one
judged window. The blackhole runs show the detour is found within about 5 s
of that, so the expected outage is roughly 10–12 s, against today's "until
the attacker stops". Decay brings the attacker back into contention about
once every half-life. One detection's worth of loss per 60 s is about 10% of
the stream at 10 pkt/s, and it is the price of not blacklisting forever on
one verdict. Phase 2's sweep (§9.2) measures it.

### 3.7 Who handles which packet type

Every gate that classifies a BATMAN packet type gets an explicit arm for both,
so neither falls into a catch-all:

| gate | `UnicastTracked` 0x0f | `DeliveryReport` 0x10 |
|---|---|---|
| `link_may_tx` (`lib.rs`), `LinkFeatures` | `tx_data` | `tx_data` |
| rx data gate (`lib.rs`, `handle_frame`) | `rx_data` | `rx_data` |
| `inner_offset` (`lib.rs`) | 31, the header | never reaches it; named, returns `payload.len()` (empty inner frame) |
| `RequiredProof` (`wayfinder-driver-core`) | `Tag` | `Tag` |
| `plan_dispatch` size check (`wayfinder-driver-core`) | refused over the egress link's `max_frame_len`; the seqno is voided (§4.1) | refused likewise; nothing to void |
| `handle_rx` dispatch (`engine.rs`) | `handle_unicast`, beside `Unicast` | `handle_credential_control` |

- **Data gate for reports.** A report exists only because data flows, so it
  rides the data gate, as next-hop proof does: a link an operator set to carry
  no data stays quiet. The consequence is stated rather than hidden: a flow
  whose *reverse* route crosses a `tx_data`/`rx_data`-off link gets no reports
  and reads as lost. `LinkFeatures` asymmetry is for fronting terminal meshes,
  where an operator who turns tracking on is told by the alarm that the return
  path is closed.
- **Routing a report.** The engine forwards it toward `dest` exactly as it
  forwards `CertReq`/`CertReply` (`handle_credential_control`: TTL, next hop,
  `DeliverLocal` at the destination). It needs the routing table and nothing
  else, and the engine already has that arm. At the destination,
  `CentralRouter` hands the `DeliverLocal` to `delivery.rs` in one call, the
  way the four credential arms are one call each.
- **Where `delivery.rs` lives.** `libs/wayfinder/CLAUDE.md` puts new
  control-plane exchanges in `auth/` so each builds its own frames. The
  ledgers have to run on an open mesh, where `CentralRouter::auth` is `None`,
  so `delivery.rs` sits beside `auth/` and follows the same pattern: it builds
  both headers and reads `K_SD` through a borrowed key view of `OgmAuth` when
  there is one. The tag computation itself stays in `auth/pairwise.rs`.
- **On an open mesh** the epoch is the same boot counter (§3.1), which needs
  no key; both tags are zero and the destination counts every tracked frame
  without verifying. Nothing is authenticated there anyway (§4.2).

## 4. Correctness and edge cases

### 4.1 Bounded state, bounded traffic

Both ledgers and the engine's factor map are fixed-capacity with least-recent
eviction. An evicted source row only delays judgement: its pending seqnos are
dropped unjudged, and its factors are removed. An evicted receiver row costs
its source one timeout's worth of "lost" verdicts, the safe direction.
Receiver rows are created only by verified frames (§3.3).

Report traffic is at most one report per 16 counted frames, or one per report
period, per active source, and it stops when data stops. Per data frame:

| stream | frames per report | report bytes per data frame, per hop |
|---|---|---|
| ≥ 8 pkt/s | 16 | 4.4 |
| 2–8 pkt/s | 4–16 (2 s period) | 4.4–18 |
| one per 0.5–30 s | 4 | 18 |
| one per 30–120 s | 4 → 1 (120 s cap) | 18 → 71 |

On LoRa (SX126x/RYLR998 PHY, BW 125 kHz, CR 4/5, 8-symbol preamble, explicit
header, CRC, before the driver's own framing), with a 100-byte payload and an
authenticated directed trailer: an untracked data frame is 133 bytes, a
tracked one 155 bytes, a report 71 bytes (47 + the 24-byte trailer).

| SF | untracked frame | tracked frame | report | added per data frame (1 report per 4) |
|---|---|---|---|---|
| 7 | 220 ms | 251 ms | 128 ms | 31 + 32 = 63 ms (+29%) |
| 9 | 697 ms | 800 ms | 411 ms | 103 + 103 = 206 ms (+30%) |
| 12 | 5.1 s | 5.7 s | 3.1 s | 0.66 + 0.78 = 1.4 s (+28%) |

About 30% more airtime per data frame, half of it the header and half the
reports, at any spreading factor. **That cost is accepted** for a mesh that
turns tracking on: it is the price of a data-plane signal an insider cannot
forge, tracking is off by default (§3.1), and an operator on a duty-cycled
LoRa mesh who does not face the insider threat leaves it off. Halving the
report share means `PERIOD_GAPS` 8, which doubles detection time at low rates;
§9.5 keeps it at 4.

On a fragmenting medium the cost rises in whole fragments, not smoothly: a
frame that fitted in *n* fragments may now take *n* + 1.

**The payload ceiling per medium.** The 22 bytes come out of every medium's
reassembly cap. Each cap counts the 14-byte link header
(`[dst][src][protocol]`); on an authenticated mesh a data frame also carries
the 24-byte directed trailer. The largest inner frame (the encapsulated host
frame) a data frame can carry:

| medium | reassembly cap | `Unicast`, authenticated | `UnicastTracked`, authenticated | `UnicastTracked`, open mesh |
|---|---|---|---|---|
| BLE (`libs/blue`, `MAX_REASSEMBLED_LEN`) | 270 | 223 | 201 | 225 |
| 802.15.4 (`libs/ieee802154`) | 512 | 465 | 443 | 467 |
| raw LoRa (`libs/lora-link`) | 512 | 465 | 443 | 467 |
| rylr998 (`libs/rylr998`, `frag.rs`) | 512 | 465 | 443 | 467 |

`270 − 14 − 31 − 24 = 201`, and likewise for the others.

**A tracked frame over its egress link's cap takes no verdict.** If the
frame were sent and refused by the link's `send`, it would read as lost and
charge the first hop, which never saw it: a false alarm against an honest
neighbour, and in Phase 2 a route moved for a local MTU problem. So
`plan_dispatch` compares the assembled frame with the egress link's declared
`FanOut::max_frame_len`, the check `merged_frame_fits` already makes for a
multicast merge (#233 is the same failure for an OGM). A tracked frame over
it is not sent, and the router marks its seqno **void**: judged, neither
received nor lost, and counted as `oversize` in the §5 metric, beside the
existing oversize counter. The seqno is still consumed, because it was taken
in `handle_local` before the egress was known; a void bit is exactly what the
ledger does with a seqno it never sent. A link that declares no `fan_out`
(UDP, raw L2) declares no cap either, and carries Ethernet-sized frames.
A frame that fits the source's link but not a *later* hop's medium is lost
at that relay, and reads as lost against the first hop. That verdict is
true: data of that size does not arrive along that path, and moving to a
path that carries it is the right response.


### 4.2 Who can lie

- **An insider relay on an authenticated mesh** cannot make a "received"
  verdict (§3, the invariant). Dropping data or reports reads as lost (§3.4).
  Forwarding a header-only or junk-payload frame under a real `(orig, seqno)`
  fails the data tag, so the destination does not count it and it reads as
  lost. Rewriting `orig`, `epoch` or `seqno` fails the tag likewise.
  Replaying a recorded report changes nothing within a boot and is refused
  across one (§3.3).
- **Replaying a recorded data frame**, by an insider or by any member in
  radio range of the path, cannot move a row the live source holds (§3.3). A
  frame from an earlier boot names an older epoch and is refused. A frame from
  this boot is behind `highest`, because seqnos only increase within an
  epoch: if it is one of the last 64 it sets the bit of a frame that the
  replayer did carry to the destination's path, which it could equally have
  forwarded then; anything older changes nothing. Setting a bit behind
  `highest` does not protect a row from eviction (§3.3).
- **An off-path member** cannot create or move a receiver row under another
  source's `orig` with anything it makes: it fails the tag (§3.1, §3.3). With
  frames it recorded from a source to *this* destination (the data tag binds
  `dest`), it can create a row only while the destination holds none for that
  source, and hold it only by replaying the recording forward, re-creating
  the row after each release (§4.4). If the source is live and its counter is
  intact, its next frame names a newer epoch and takes the row back at once.
  It does not if the source's host lost its counter file and restarted below
  the recording's epoch (§3.1, §4.4). What that buys an attacker is the limit
  in §4.4.
- **An insider on the report path but not the data path.** The forward route
  S→D and the reverse route D→S are chosen independently and are often
  asymmetric. Say S's data goes through honest N and D's reports come back
  through captured M. M drops the reports, S's frames through N time out as
  lost, and the verdict lands on **N**, a hop that did nothing wrong. §3.4's
  rule that "no report" means lost is still right (judging it unknown would
  let a forward-path dropper go unjudged, and D cannot report on a flow it
  never saw), so this is a limit, stated:
  - *Phase 1:* M can raise and hold a false `DataNotDelivered` against N for
    as long as it likes, and the false ratio feeds the ML features (§7.3).
    §5's alarm text does not name N as the culprit for this reason.
  - *Phase 2:* the factor demotes N. If M is S's next-best first hop toward
    D, S's data now goes through M: a relay that carried none of this flow
    has drawn it onto itself, and since payloads are not encrypted end to
    end, that is attraction for eavesdropping as well as for dropping. M then
    forwards data and reports honestly and reads good, so the two-hop rule
    does not fire. When N's ratio decays toward unknown (60 s half-life), S
    tries N again and M drops reports again, so M holds the flow for most of
    each half-life. This needs one captured relay on the reverse path, far
    less than §4.4's 32 recordings. §9.2 weighs it, and the shadow-mode sweep
    measures it before Phase 2 is turned on.
- **An insider at the destination** controls the destination's own traffic
  anyway. It can claim it received nothing, which costs that source only its
  route *to that destination*. The factor is per `(dest, neighbour)`, never
  per neighbour.
- **On an open mesh** anyone can forge a frame or a report. A forged "nothing
  arrived" for an honest first hop would push traffic onto the forger's path.
  So on an open mesh the ratio feeds metrics, the alarm and the ML features,
  and never ranking.

### 4.3 Loops and oscillation

The factor only lowers a path's rank in this node's own `select_path`, so it
cannot create a path. A route that the factor moves stays one that BATMAN
already considered viable, the same fail-safe `ml/README.md` gives the learned
model. What other nodes see changes only as the re-flooded TQ stepping to the
undiscounted TQ of another path this node really holds (§3.6): never above a
real path's value, and only when this node's selection changes. To a
downstream node that is the same event as this node's best path degrading,
which BATMAN already handles, and it happens no more often than the
alternation below. Two paths
alternating under the factor need both ratios to fall, and with the 60 s
half-life the alternation period is bounded below by that. A loop through the
destination's neighbours (#286) loses data, which this signal sees as loss on
the first hop that sends into it. It does not see the loop itself.

### 4.4 Limits

- **A dropper past the first hop that every first hop leads to.** It is
  detected (ratio and alarm) but not avoided. Avoiding it needs source routing
  or per-hop reports, which is out of scope.
- **A grayhole under the threshold** stays under the alarm. Under Phase 2 it
  is still discounted in proportion. A 10% dropper costs its path 10% of its
  rank, which may or may not move the route. That is the right answer for an
  expected-delivery metric.
- **Low-rate flows** judge slowly, in proportion to their rate (§3.4), and
  never wrongly: the timeout is timed from a group's last frame and scales
  with the gap.
- **High-rate flows over a slow return path** are judged lost past
  `rate × trip ≈ 48` (§3.4, rule 3).
- **More than 50% loss** stretches the destination's inter-arrival gap past
  twice the source's inter-send gap, so some frames that did arrive time out
  before their report. The ratio then reads low. Such a path is under the
  alarm threshold anyway.
- **Receiver capacity, and rows held by replay.** A destination counts at
  most `MAX_REPORTING_SOURCES` sources (32 on a host; boards are never
  destinations, §3.1). A row whose `highest` advanced within its last report
  period cannot be evicted (§3.3), so a source that starts sending once every
  row is protected is not counted, and reads as lost on every first hop it
  tries. A live source's own row is always protected, so this only ever
  affects a source that is *starting* a flow to that destination, or resuming
  one after its row was released (120 s quiet).
  - **Honestly**, it takes 32 sources sending to one host at once. The
    operator sees the destination's occupancy at 100% and its "no free row"
    counter rising (§5).
  - **By replay**, a member needs, for each of the 32 rows, a recording of
    tracked frames *to this destination* from a source that is not now
    sending to it, and must keep replaying each recording forward: one frame
    per report period holds the row. When the recording runs out the row is
    released 120 s after its last advance (§3.3), the destination then holds
    no row for that source, and frame 1 of the same recording creates it
    again. No rule stops that: the row was released, so nothing remembers
    the recording's epoch. A recording of *n* ≥ 2 frames therefore keeps a
    row protected for about *n* of every *n* + 1 periods, **with no end**,
    for as long as the member keeps replaying. Only a frame from the live
    source, which names a newer epoch, takes the row back (§3.3). So the
    32-row residual below is sustained, not time-limited.
  - **What it buys against Phase 2.** If the victim's flow to the
    destination starts while all 32 rows are held, the victim's frames are
    not counted, so its first hop reads lost. The factor moves it to a second
    first hop, which reads lost too, and the two-hop rule (§3.6) then returns
    the order to `effective_tq`, which may hand the route back to the
    insider. **The drop is still detected**: the victim's alarm stands on
    both first hops, and the destination's counter shows the refused source.
    It is not avoided.
  - So, under the design as written, the red-team verdict for S.4 (selective
    forwarding by a captured relay) is **PARTIAL**: always detected; avoided
    unless the insider also holds recordings of 32 other flows to the same
    destination and replays them from before the victim's flow starts. A
    smaller `MAX_REPORTING_SOURCES` lowers that bar proportionally, which is
    one reason a host's profile keeps 32.

- **No key for the other end.** Both tags need `K_SD`, which the key cache
  holds only while it has room for the other endpoint's certificate
  (`MAX_NEIGHBOR_KEYS`). Without it the destination cannot verify or report,
  and the source judges on timeout: the route reads as lossy. That fails
  safe, but noisily on a node whose cache is smaller than the set of nodes it
  talks to, so the metric counts untaggable frames and reports separately.
- **No durable counter, or a lost one.** A shell with no store, whose write
  fails, or whose record is unreadable or bound to another key passes `None`,
  and that node's own data is untracked (§3.1); the last two also raise
  `DeliveryEpochLost`. A shell that passed a value it had not durably written
  would reuse epochs across reboots, and with them replayable frames and
  reports, so the rule is write-then-use. A host whose operator-provisioned
  identity outlives a deleted counter file restarts at a random value: an
  epoch is reused with probability about `boots / 2³¹`. Otherwise, with no
  attacker, the cost is at most 120 s of uncounted frames per destination
  still holding a newer epoch (§3.1, §3.3). **Under replay it is not
  bounded:** in the half of cases where the new start lands below the old
  run's epochs, any member holding the old run's recorded frames to a
  destination holds that destination's row at the old epoch, by the replay
  bound above, and the live source's frames to it are refused as older for as
  long as the member keeps replaying (§3.1). The source raises
  `DataNotDelivered` on its honest first hops and, under Phase 2, the
  two-hop rule then returns its order to `effective_tq`. §9.3 records this as
  a cost of option A on a provisioned host.

- **Seqno exhaustion**: 2³² frames per boot per source (§3.1). The source
  stops tracking until it reboots, and the metric says so.

### 4.5 Tests the implementation starts from

Each is a failing test before its code, per the `tdd` skill:

1. `UnicastTracked` and `DeliveryReport` round-trip through `wire.rs`, with
   `ttl` at byte 2 of both, as in `Unicast`. A relay forwards a tracked frame
   with everything but `ttl` unchanged and `ttl` decremented. A truncated
   `UnicastTracked` (under 31 bytes) and a truncated `DeliveryReport` (under
   47 bytes) are dropped through `handle_rx` with no panic, and
   `libs/batman/fuzz` reaches both types: every relay, every board included,
   parses them from the air.
2. With tracking on, `handle_local` emits only `UnicastTracked`, with the
   router's `boot_epoch` and consecutive seqnos per destination. A row
   re-created after eviction starts at `seqno_floor`, above every seqno its
   predecessor used. With `boot_epoch: None`, it emits plain `Unicast`.
2b. A tracked frame whose assembled length exceeds the egress link's
   `FanOut::max_frame_len` is not sent, and its seqno is void: it is never
   judged lost, no ratio moves, and the `oversize` counter rises. One that
   fits is sent.
3. The receiver ledger reports after 16 counted frames, or after the report
   period, and never with nothing new. The period follows the inter-arrival
   gap within 2–120 s. Its bitmap matches the seqnos counted. A frame of a
   newer epoch resets the row at once. A row whose `highest` has not advanced
   for 120 s is released, and the source's next frame (of any epoch,
   including an older one after a lost host counter) creates a fresh row.
4. The source ledger judges each seqno once. A group uncovered `timeout` after
   its *last* send is judged lost, and no earlier. **Low rate:** a lossless
   stream at 1 pkt/s and at one frame per 20 s is judged entirely received.
   A seqno leaving the ring unjudged is lost. A replayed old report changes
   nothing. A report ahead of `next_seqno` is refused and counted. **A report
   from a previous boot's epoch is refused and counted.** A report recorded
   for an earlier row to the same destination changes nothing in the new
   row.
5. A report whose tag does not verify under `K_SD` is refused (authenticated
   mesh). One tagged for a different `(orig, dest)` pair, or the reverse
   direction, is refused too.
5b. A tracked frame whose data tag does not verify (header-only, junk
   payload, rewritten `seqno` or `epoch`) is delivered as today and not
   counted: no row, no bit, `highest` unmoved, and the source judges it lost.
   **Replayed verified frames:** one from an older epoch is refused and
   counted and leaves the row as it was; one from this epoch never advances
   `highest`, sets at most its own bit if it is within the 64, and changes
   nothing if it is older.
5c. Pinned vectors for both tags, with `K_SD` = bytes `00 01 … 1f`, source
   `orig` = `02:00:00:00:00:01`, destination `02:00:00:00:00:02`,
   `BATMAN_VERSION` 6, epoch 7, seqno (or `highest`) 42, so the counter is
   `(7 << 32) | 42`:
   - data tag, context `"wf-dt" ‖ 06 ‖ 020000000001 ‖ 020000000002`, payload
     `"wayfinder"` (9 ASCII bytes): full `frame_tag`
     `6c0a70f6c78fd6d731fa33946d9e0a69`, carried tag `6c0a70f6c78fd6d7`;
   - report tag (sent by the destination, so its `orig` is
     `02:00:00:00:00:02`), context `"wf-dr" ‖ 06 ‖ 020000000002 ‖
     020000000001`, bitmap `0x8000000000000001` big-endian:
     `a2a741b82c9568e3e0e52a25288e070e`.

   Both were computed with `wayfinder_auth::frame_tag` at `6dc5285` and
   cross-checked against an independent keyed-prefix BLAKE2s in Python. The
   truncated comparison accepts the carried 8 bytes, refuses any one of them
   flipped, and is `ConstantTimeEq` on `[u8; 8]` (§3.1).
6. The ratio decays toward unknown with the half-life when nothing is judged.
7. In `wayfinder-test`, a three-node line with the relay dropping only
   `UnicastTracked` (a test-only egress filter): the source's ratio for that
   first hop falls below 0.5 within `timeout` + 2 windows, and the alarm is
   raised.
8. Phase 2 only: in a diamond, the source's route moves off the dropping
   first hop and returns once the drop stops and the ratio has recovered.
   The source's re-flooded OGM TQ toward `dest` is the undiscounted TQ of the
   path it selected, with and without the factor. **With verdicts on the
   dropping first hop alone, the route moves** (the two-hop rule does not
   apply to one hop). When two first hops each have `MIN_JUDGED` verdicts and
   both read below 0.5, the route is the one `effective_tq` alone picks.
8b. Phase 2 only: the dropping relay's path ages out (or is evicted from a
   full table) and is relearned; it comes back under the same factor.
9. The capacity tests (`capacity_tests.rs`) cover both ledgers and the factor
   map at capacity, with least-recently-advanced eviction. **Frames with a
   spoofed `orig` that fail the data tag never create a receiver row or evict
   a verified one. A row whose `highest` advanced within its report period is
   never evicted. A row fed only by verified replays behind `highest` is
   evictable one period after its last advance. A row that has not advanced
   for 120 s is released.**
10. The host's boot counter (`wayfinder-tap`, over `FileStore`): each start
   with a record bound to this identity uses a value strictly above the last,
   and only after it is written; a write that fails passes `None`. A record
   bound to another key, or unreadable, passes `None`, raises
   `DeliveryEpochLost` and leaves the record untouched, and is never restarted
   at 0. No record with a freshly generated identity starts at 1; no record
   with a provisioned identity starts in `[1, 2³¹)` from the injected RNG. A
   board's shell passes `None` and its profile has zero rows.


`sim/tests/test_delivery.py` already pins the timing rules of 3, 4 and 6
against the sim reference, and the parity test of §7.1 holds the Rust to the
same verdicts.

## 5. Observability

- **`AlarmKind::DataNotDelivered`**, `Subject::Node` (the first hop), raised
  when a slot's ratio first falls below 0.5 with at least 16 judged seqnos,
  and cleared when it rises back above 0.7. Its meaning, and its text, is
  "data to D sent via N, **or the reports back**, did not arrive". It does
  not name N as the culprit: the dropper may be past N, or on the reverse
  path and not on N's side at all (§4.2), or a relay that predates 0x0f
  (§9.1). On an honest field this alarm is true: it is accidental loss
  (§3.5), and an operator wants it.
  #160 covers the dashboards' naming of new kinds.
- **`AlarmKind::DeliveryEpochLost`**, `Subject::Node` (this node), raised at
  startup when the boot-counter record is unreadable or bound to another key
  (§3.1). It stays up for the boot: the node is not tracking its own traffic,
  and the fix (a new identity, or restoring the right record) is the
  operator's.
- A management read (`add-metric`): per tracked destination, per first hop,
  the ratio, the judged count and the age of the last verdict. Also the two
  ledgers' occupancy as `TableOccupancy`, saturating counters of refused
  reports (bad tag, wrong epoch, ahead of `next_seqno`, no row), of
  uncounted tracked frames (bad tag, no key, older epoch, no free row), of
  tracked frames voided as oversize (§4.1), and of rows released idle, and
  whether this node is tracking its own traffic at all (`boot_epoch` present,
  seqnos not exhausted).
- `trace!` on each report sent or received (metadata only, per the logging
  rules). `debug!` on each alarm transition.

## 6. Relation to other designs

- **Design 36** (per-hop proof with delivery counts) is for an *outsider*
  wormhole, and it costs 8 bytes per proof round. This design is for an
  *insider* anywhere on the path, and it costs 22 bytes per data frame plus
  reports (§4.1). They do not compete, and design 36 §7 already says so.
- **Design 41** (rank by OGM reception ratio) measures the first hop's
  *control* plane for every destination, with no traffic needed. This design
  measures the *data* that flows, end to end. Design 41 fixes most of the
  accidental loss in §3.5 before any data is sent. This design catches what
  design 41 cannot see by construction: loss that is selective, or beyond the
  first hop. Both lower a path's rank. Design 41 does it in the TQ itself,
  which every downstream node then sees; this design does it only in what the
  node selects, and what it advertises follows that selection (§3.6).
- **Design 27** (link-layer encryption) hides packet types from an outsider,
  not from an insider, who decrypts per hop. Nothing here changes.
- **`auth/pairwise.rs`'s reboot replay** needs the same per-boot value as
  §3.1's epoch. This design adds the boot counter for its own use only; using
  it there is a separate change.

## 7. The ml lane's half

None of this needs a Rust change from the ml lane:

1. **Sim reference (shipped with this doc).** `wayfinder_sim.delivery`
   computes the §3.2–§3.4 ledger from `Flow` traces, and
   `scenarios/delivery_reports.py` gives §3.5's numbers. Once the binding
   exists, a parity test runs both on the same seeds.
2. **Binding (Phase 1, out of lane, a few lines).** `PyDriver.delivery_ratios()
   -> list[(dest, neighbour, ratio, judged)]`.
3. **Features (`ml/src/.../schema.py`, schema v3).** Two per-candidate columns,
   `delivery` (ratio, 1.0 if unknown) and `delivery_judged`
   (log-scaled count). The oracle already labels around an insider
   (`oracle.withhold`), so roadmap 2.2's retrain needs no label change.
4. **Attack primitives and scenarios.** The ml lane adds to `insider.py`: an
   insider that forwards a tracked frame's header with its payload stripped
   or replaced, and one that records the tracked frames and reports it relays
   and replays them later: within the boot, across a source reboot, and
   forward into a destination that holds no row for that source, re-creating
   it after each release (§4.4); and a **report-path dropper** that drops only
   `DeliveryReport` (§4.2). `selective_forwarding.py` gains a Phase 2 arm,
   run on an asymmetric topology where the reverse route crosses the
   report-path dropper, which measures how long that dropper holds a flow it
   was not carrying. The security engineer then adds three red-team cases on
   those primitives, **header-only/junk forwarding**, **frame and report
   replay** and **report-path dropper**, and re-judges the
   selective-forwarding case (roadmap S.4). Under the design as written the
   expected verdict is PARTIAL, with two stated gaps: §4.4's sustained
   residual (rows held by replay at the destination) and §4.2's report-path
   attractor under Phase 2.


## 8. Alternatives considered

- **A. Watchdog overhearing** (Marti et al., 2000): the sender listens for its
  next hop retransmitting. It needs a shared medium in both directions, which
  rules out `UdpMulti`/VPN links, directional radios and multi-interface
  relays. It also catches only the first hop, and a dropper can transmit
  with a corrupted body or at low power. Rejected as the primary signal.
- **B. Per-hop acknowledgements.** Airtime per frame on a duty-cycled medium,
  and an insider acks what it then drops. Rejected for the same reason as
  design 36 §8.C.
- **C. Infer delivery from transport traffic** (TCP retransmits on the TAP).
  The router never sees the transport, and UDP flows give nothing to infer
  from. Rejected.
- **D. Track only a sample of frames, or send dedicated probes.** Anything
  distinguishable from ordinary data can be forwarded selectively. Rejected:
  this is why §3.1 is all or nothing.
- **E. Carry counts in the destination's OGM.** OGMs are flooded, so every
  node would pay for every pair's counts, and OGMs are signed by the
  originator but cannot be paced by data. Rejected for cost.
- **F. Per-neighbour factor instead of per `(dest, neighbour)`.** Simpler
  state, but one dishonest destination (§4.2) or one lossy far branch would
  then penalise a neighbour for every route through it. Rejected.
- **G. Count frames by header alone, without a data tag.** 8 + 8 bytes
  cheaper. Rejected: the destination would vouch for whatever a relay sends
  under a real `(orig, seqno)`, so a selective forwarder strips the payload and
  passes (§4.2).
- **H. Persist `next_seqno` instead of an epoch.** A flash write per frame or
  per batch, on boards that must survive an unclean power cut, the same
  objection `auth/pairwise.rs` records. Rejected for one counter write per
  boot (§3.1).
- **I. A random per-boot epoch, adopted after a quiet spell** (this doc's
  second draft). No flash needed, but the destination cannot tell a new
  random epoch from an old one replayed. Any member that recorded an earlier
  boot's frames waits for a pause and replays one, the destination adopts the
  old epoch, and the source's live frames go uncounted for as long as the
  member keeps replaying. Rejected.
- **J. A random epoch confirmed by a challenge.** The destination puts a
  fresh challenge in a report for each new epoch, and adopts the epoch once
  the source's frames come back bound to it. That restores freshness, but the
  destination has to hold and challenge every candidate epoch, an attacker
  holding recordings from more old epochs than the destination has candidate
  slots wins the race for them, and it costs a round trip after every reboot.
  Rejected for the counter, which needs neither.
- **K. Start a provisioned host's lost counter at the wall clock**
  (`max(record + 1, unix_seconds)`, or `unix_seconds` with no record and a
  provisioned identity, falling back to random when the clock is earlier than
  the build time). It would put a restarted epoch above every old one in the
  normal case, closing §3.1's "restarted below" limit. Rejected: a mesh host is
  not reliably time-synced at boot (#288 was exactly this on the hil rig), and
  the fallback test catches only a clock *before* the build, not one that is
  plausible but behind the last run's. A clock that is behind silently gives
  the case it was meant to remove, and one that is ahead and later corrected
  burns epochs, so the guarantee would rest on a time source the design does
  not control. The limit is stated instead (§3.1, §4.4, §9.3). If the host
  shells later gain a trustworthy boot-time clock, this is the cheap fix.

## 9. Decisions for Ben

1. **Wire compatibility.** Two new packet types. A node that predates them
   drops `UnicastTracked` instead of relaying it, so a mixed mesh with
   tracking on loses data across old relays. **Recommendation:** no
   `BATMAN_VERSION` bump, upgrade in lockstep, and keep the setting off by
   default, as design 36 §9.1 recommends for its own change. Every node
   builds from this tree, but boards are reflashed by hand and so are the last
   to upgrade, and a board that predates 0x0f is a black hole for tracked
   data. So before turning tracking on, the operator checks every board's
   build over the management API. The alternative is a version bump, which drops
   *all* frames between mixed nodes. The per-data-frame cost is 22 bytes
   (12.4% of a 178-byte rylr998 fragment, and 22 bytes off every medium's payload
   ceiling, §4.1) and about 30% airtime on LoRa with reports (§4.1).
2. **Phase 2 (ranking) in or out.** **Recommendation:** accept the design with
   Phase 2, scoped to `select_path` (§3.6), but build it only after Phase 1
   has run in the sim's reroute and mobility sweeps with the factor computed
   and *not applied*. The PR that turns it on quotes those sweeps' delivery
   and reroute numbers with and without it. The §3.5 honest-field numbers say
   it will also act on accidental loss, and that interacts with design 41.
   **What it claims, after the replay review:** a selective forwarder on the
   first hop is always *detected*, and is *avoided* except in two cases, so
   S.4 would be PARTIAL, not HELD:
   - **Rows held by replay** (§4.4): the insider also holds recordings of 32
     other flows to the same destination and replays them from before the
     victim's flow starts. A recording re-creates its row after each
     release, so this is sustained for as long as the attacker keeps
     replaying, not time-limited. The outcome is today's (the route stays on
     the insider), with an alarm that today does not exist.
   - **A report-path attractor** (§4.2): one captured relay on the *reverse*
     path, not the forward one, drops reports, demotes the honest first hop,
     and draws the flow onto itself if it is the next-best first hop; it
     reads good there, so nothing demotes it, and it holds the flow for most
     of each 60 s half-life. This needs only one captured relay, and it is
     worse than today: today that relay is not on the flow at all.

   The shadow-mode sweep therefore runs the report-path dropper on an
   asymmetric topology (§7.4) and reports how long the attractor holds the
   flow, beside the delivery and reroute numbers. **The recommendation is
   narrowed, not dropped:** accept Phase 1 outright (detection, and an alarm
   worded so it blames no one, §5); accept Phase 2's design, but turn it on
   only if that sweep shows the attractor's hold, weighed against the
   selective forwarder it removes, is a net gain on the fields where both
   are possible. If it is not, Phase 2 stays off and the ratio stays a
   Phase 1 signal and an ML feature.
3. **A persisted boot counter, now or with Phase 2.** It is what lets a
   destination order a source's epochs and refuse a replay from an earlier
   boot (§3.1). Since no board originates data (§3.1), it costs, today: a
   36-byte file per host (`wayfinder-tap`, the identity's public key and a
   `u32`), one constructor argument through the four shells that build a
   router (`wayfinder-tap`, `wayfinder-tick-driver`, `wayfinder-py`, and
   `wayfinder-embedded-driver`, which passes `None`), and one alarm kind. No
   flash region, no `wayfinder-storage` primitive and no board change, until
   a board gains local egress.
   - **A. The counter now (recommended).** Phase 1's ratio is then honest
     against replay as well as against dropping: a recording from an earlier
     boot cannot take a destination's row while the source is live.
   - **B. Phase 1 on a random per-boot epoch, the counter with Phase 2.**
     Nothing persisted. The destination cannot order random epochs, so it
     needs §8.I's "adopt a different epoch after a quiet spell" rule, and any
     member holding a recording of an earlier boot can take the row after a
     pause. The victim's frames then go uncounted and its honest first hops
     raise `DataNotDelivered`: a false alarm that the attacker can sustain.
     That cannot move a BATMAN route in Phase 1, but the ratio is an input of
     the learned next-hop model (§7.3), so once that model ranks, a false
     "lost" is routing input. It also means building and testing two
     receiver epoch rules, one of them thrown away.
   A wins: with no board involved, all B saves is a small host file and a
   constructor argument, and it pays for that with a forgeable alarm.

   **A's own cost, on a provisioned host.** A host whose identity was
   provisioned by an operator, and whose counter file is then lost while the
   identity survives, cannot tell that from a first boot, and restarts at a
   random value (§3.1); failing closed there would fail every new
   deployment. About half the time the restart lands below the old run's
   epochs, and then any member holding the old run's recorded frames to a
   destination can keep that destination refusing the live source as
   "older", sustained, with no alarm: the same forgeable false "lost" as B,
   but only after a lost file on such a host, not after every reboot. The
   operator's way out is a new identity. A wall-clock start would close most
   of it and is rejected (§8.K: a host is not reliably time-synced at boot).
   A still wins: B has this exposure on every boot of every node.

4. **Lane split.** **Recommendation:** `wire.rs` and the engine are the
   routing engineer's (R.2). The data tag, the report tag and their checks
   are the security engineer's. `delivery.rs`, the gates, the alarm, the
   metric, the `plan_dispatch` size check and the host's counter file are the
   routing engineer's. The firmware lane's part is the board profiles and the
   board-image check: the two new `define_profile!` fields have no default, so
   the routing PR that adds them edits every call (Scope) in the same PR, or
   every board stops building. The board files in it (`libs/wayfinder-nrf`,
   and the stm32f411, wl55jc and esp32 `main.rs`) are firmware's, so the
   firmware engineer peer-reviews them, runs `just build-esp32` and
   `just clippy-esp32` (CI does not), and checks the `.text + .rodata`
   before/after the PR quotes for the WL55 and the STM32F411 (§3.1). Order:
   the sim reference (ml, this PR) → wire + ledgers + gates + metric +
   `boot_epoch` + every profile at zero (routing, with firmware's review of
   the board profiles) → tags (security) →
   binding, features and attack primitives (ml) → red-team cases (security)
   → Phase 2 (routing).
5. **Constants.** `REPORT_EVERY_FRAMES` 16; report period
   `clamp(4 × gap, 2 s, 120 s)`; `timeout = 2 × period + 1 s`; groups of 8,
   timed from their last send; ring 64; `MIN_JUDGED` 8; `RATIO_HALF_LIFE_MS`
   60,000; alarm below 0.5 with 16 judged, clear above 0.7; the two-hop rule
   at two first hops; receiver rows released after 120 s without an advance;
   data tag 8 bytes, report tag 16; rows 16 and 32 on a host, 0 on a board.
   **Recommendation:** accept them. They are configuration, not wire (except
   the two tag lengths), the sim reference pins the timing ones, and the
   Phase 1 sim run (point 2) is where they get tuned.

## 10. Key file map

- `libs/batman/src/wire.rs`: `BatmanPacketType` (add 0x0f, 0x10), new
  `BatmanUnicastTrackedPacket`, `BatmanDeliveryReportPacket` (the latter
  implementing `CredentialControlHeader`).
- `libs/batman/src/engine.rs`: `handle_unicast` matches the tracked type;
  `handle_rx` sends 0x10 to `handle_credential_control`. Phase 2:
  `select_path`, the `delivery` factor map, `set_delivery`.
  `effective_tq`, the OGM re-flood and `next_hop_unproven_ok` are not changed.
- `libs/wayfinder/src/lib.rs`: `handle_local` builds the tracked header and
  feeds the source ledger; the local-delivery path feeds the receiver ledger;
  `poll` emits due reports and judges timeouts. `link_may_tx`, the rx data
  gate and `inner_offset` gain explicit arms (§3.7). The constructor takes
  `boot_epoch`.
- `libs/wayfinder/src/delivery.rs`: both ledgers and both frame builders.
- `libs/wayfinder/src/auth/pairwise.rs`: `tag_data`/`verify_data` and
  `tag_report`/`verify_report` over `frame_tag` and `NeighborKeys::pairwise_key`.
- `libs/wayfinder-driver-core/src/lib.rs`: `RequiredProof::Tag` for both
  types; `plan_dispatch` refuses a tracked frame over the egress link's
  `max_frame_len` and voids its seqno (§4.1).
- `libs/wayfinder-alarm`: `AlarmKind::DataNotDelivered` and
  `AlarmKind::DeliveryEpochLost`.
- `bins/wayfinder-tap`: the boot-counter file (identity public key + `u32`)
  over `wayfinder-storage`'s `FileStore`, read, bound-checked, advanced and
  written before the router is built (§3.1).
- The other shells that construct a router: `wayfinder-tick-driver` and
  `wayfinder-py` take `boot_epoch` from their caller;
  `wayfinder-embedded-driver` passes `None`.
- Every `define_profile!` call gains the two fields: at 0 in
  `libs/wayfinder-nrf/src/lib.rs`, `bins/wayfinder-stm32f411/src/main.rs`,
  `bins/wayfinder-wl55jc/src/main.rs` and `bins/wayfinder-esp32/src/main.rs`
  (firmware's files, §9.4); at host or test values in
  `libs/wayfinder/src/lib.rs`, `router_ops.rs`, `capacity_tests.rs`,
  `libs/wayfinder-driver/src/driver.rs` and
  `libs/wayfinder-embedded-driver/src/lib.rs`. The ledger paths in
  `delivery.rs` and `lib.rs` sit behind the const capacities, so a zero-row
  board links none of them (§3.1).
- **Not in this design's build order**, for the first board that gains local
  egress: `wayfinder-storage`'s `MonotonicCounter` (§3.1's per-part table),
  its region in that board's `memory.x` or `partitions.csv`, and
  `libs/wayfinder-memory-layout`'s `build.rs` check learning a second region.

- `libs/wayfinder-py`: `delivery_ratios()`.
- `sim/src/wayfinder_sim/forge.py`: `PACKET_UNICAST_TRACKED`,
  `PACKET_DELIVERY_REPORT`. `sim/src/wayfinder_sim/insider.py` classifies
  only `PACKET_BCAST`, `PACKET_UNICAST` and `PACKET_MCAST` as data
  (`DATA_PACKET_TYPES`), so 0x0f must be added there or every insider
  scenario silently stops dropping tracked data; plus the two primitives of
  §7.4.
- `sim/src/wayfinder_sim/delivery.py`, `sim/scenarios/delivery_reports.py`
  (shipped): the reference ledger and §3.5's numbers.
  `sim/scenarios/selective_forwarding.py`: the Phase 2 arm.
- `libs/wayfinder-shark`: dissect both types.
