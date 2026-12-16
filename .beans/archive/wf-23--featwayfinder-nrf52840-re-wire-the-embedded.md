---
# wf-23
title: 'feat(wayfinder-nrf52840): re-wire the embedded management API on the board'
status: completed
type: feature
priority: normal
tags:
    - 'area::embedded'
    - blocked
    - 'effort::M'
created_at: 2026-09-28T04:40:32Z
updated_at: 2026-09-28T04:40:39Z
---

> Imported from GitLab wf-21, opened 2026-08-27, closed 2026-09-08.

## Summary

The nRF52840 board runs `driver.run()` and is **not inspectable over the
management API**. The `UARTE1` + `EmbeddedQueryChannel` + `serve` wiring was
deliberately removed from `bins/wayfinder-nrf52840/src/main.rs` during BLE
bring-up on `bjc/ble-nrf-bringup` ("removing the management API was deliberate.
We can bring it back later if we want").

All the machinery is still in tree and untouched:

- `wayfinder-server`'s `embedded` feature — `framing.rs` (4-byte BE
  length-delimited, `MAX_FRAME_LEN` 8 KiB) and `embedded.rs`
  (`EmbeddedQueryChannel` / `Tx` / `Rx` over `embassy-sync`)
- `wayfinder-embedded-driver`'s `mgmt` feature — `run_with_mgmt`
- `wayfinder-client`'s `connect_serial`

Both dependencies are still declared in the board's `Cargo.toml` specifically so
that restoring this is a `main.rs` change only. The `libs/*` side was never
touched.

## Why it matters

Without it, a board with no debug probe attached — the dongle in particular —
has no way to answer "what does this node think the topology is". `GetLogs` over
the management port is the whole reason the bounded record ring in
`libs/wayfinder-log` exists.

## What's needed

- [ ] Re-wire `run_with_mgmt` in `bins/wayfinder-nrf52840/src/main.rs`, taking
      the RADIO/peripheral ownership question with BLE into account (this is why
      it came out in the first place).
- [ ] Decide whether the dongle gets the same treatment or waits — see the
      parked plan to move the management API onto BLE L2CAP instead of a VCOM
      side channel.

## Related

- The unresolved HardFault when a management client attaches (filed separately)
  is a reason to be careful here, not a reason to leave it unwired — the crash
  is currently unreachable only because the feature is off.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-28.

I think this ticket is incorrect. We do management over the USB now. See /Users/benjcape/sources/wayfinder/libs/wayfinder-nrf/src/node.rs

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-08.

Closing: this landed without the ticket being updated. `libs/wayfinder-nrf/src/node.rs:332` runs `join(driver.run_with_mgmt(&query_rx), usb.run(&query_tx))`, so both nRF boards serve the management API over the USB CDC port today.

The blocker this ticket recorded — "the RADIO/peripheral ownership question with BLE" — was dissolved by 24bb722, which dropped the SoftDevice entirely. There is no advertising-set arbiter left to contend with, and `libs/wayfinder-nrf` no longer references `nrf-softdevice` at all.

Second checkbox (the dongle) is covered too: `node::run` is the shared bring-up both boards go through, so the dongle gets the USB management port from the same code path. The parked BLE-L2CAP alternative is moot for now, since BLE is off the nRF.

Consequence worth recording for wf-52: **wf-55's enrolment path has a live transport today.** `wayfinderctl csr` over `wayfinder-client`'s `connect_serial` can reach a board, so "enrol a board over the management port" is no longer gated on transport work — only on wf-53.

---

_Migrated from GitHub issue [#23](https://github.com/benj2468/wayfinder/issues/23), opened by benj2468._
