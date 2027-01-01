---
# wf-u5zc
title: 'feat(encrypt): run wireguard on the boards with a no_std core'
status: draft
type: feature
priority: low
tags:
    - agent::security
    - effort::L
created_at: 2027-01-01T21:39:04Z
updated_at: 2027-01-01T21:39:04Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Ben, 2027-01-01: keep design 70's split (WireGuard for unicast, design 27's linksec for broadcast and multicast) for now, but "a no_std wireguard implementation is right up wayfinder's alley". Today boards get no end-to-end encryption for their own traffic, because only `wayfinder-tap` runs WireGuard (design 70 §6: "Boards are not touched"). This bean gets them there without writing WireGuard ourselves. It waits until wf-t4nl's `wayfinder-encrypt` has landed, since that is what is ported.

**Where gotatun-noise needs std (0.1.0, about 4,000 lines of source):**

| in gotatun-noise | uses | change to |
|---|---|---|
| `handshake.rs` TAI64N timestamp | `SystemTime::now()` | a timestamp the caller passes in |
| `timers.rs`, `sleepyinstant` | `Instant::now()` | `now` passed in, as `KeySwap` does (`wg_swap.rs`, on #742, not yet merged) |
| `rate_limiter.rs` | `HashMap` | a fixed-capacity `heapless` map |
| `index_table.rs` | `HashSet` + `Mutex` | a fixed table owned by one caller, no lock |
| the crate | `rand`, `parking_lot`, `bytes`, `zerocopy/std`, `nix` on unix | a caller-supplied RNG; the rest dropped |
| crypto | `gotatun-crypto` | RustCrypto, already `no_std` and in the tree |

**The one real problem: boards have no wall clock.** WireGuard refuses an initiation whose TAI64N timestamp is not newer than the last one from that peer. It needs only a number that always rises, not real time: a boot counter kept in flash in the high bits and milliseconds since boot in the low bits. The counter goes in the identity record `wayfinder-storage` already persists. That record's `checkpoint_unix` (`libs/wayfinder-embedded-driver/src/identity.rs`) does not serve as the timestamp: it under-counts power-off time and moves only at a checkpoint, so two boots with no checkpoint between them start from the same value and a restarted board's initiations would be refused until its clock passed the last one sent.

**Steps:**

1. Measure on the nRF52840 and the WL55: a handshake (four X25519 operations and BLAKE2s), and RAM per session against the WL55's 64 KB. wf-220 will measure the cipher; nothing is measured yet. A board that cannot afford it stays hop by hop only.
2. Offer a `no_std` feature upstream to GotaTun: the core with time and randomness passed in, the OS behind `std`. If they decline, fork it under `libs/` (`wayfinder-wg`); its files stay MPL-2.0.
3. Differential tests: run the `no_std` core on the host against unchanged `gotatun-noise` in both directions, and fuzz the two side by side. The port is shown equal to the audited code byte for byte, not claimed correct.
4. Make `wayfinder-encrypt` `no_std`, with its state in `CentralRouter` and sealing in the driver core, as wf-b7rd does for linksec.
5. Boards opt in by feature, the nRF first, within their footprint and stack budgets. `KeySwap` (#742, not yet merged) is written `no_std`.

Rejected: writing WireGuard from the spec on our own primitives. That is "a protocol of our own", the code-we-would-own cost for which design 70 §3.2's library table turns `snow` down.

Needs: a design before code (status draft). Nothing in this bean has been measured on a board.
