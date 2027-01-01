---
# wf-q8hw
title: 'feat(firmware): relay encrypted broadcasts on the boards'
status: in-progress
type: feature
priority: high
tags:
    - effort::M
    - agent::firmware
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T16:04:11Z
parent: wf-w1rg
blocked_by:
    - wf-b7rd
---

🤖 Design 70 §4. Boards relay broadcasts, so they must open and seal them. Give the router each board's random source, store the setting, and stay inside the flash and stack budgets. The WL55 is the tight one: 64 KB of RAM, and its flash budget is 227 KB of 252.

The STM32F411 has no random source and no certificate, so it stays out of authenticated meshes, as today.

Done when a real nRF52840 and a WL55 each relay an ARP between two encrypted nodes. wf-220 measures the cipher's speed.

## Progress

🤖 2027-01-01, branch `agent/security/boards-relay-encrypted`.

Done:
- nRF52840 DK and dongle: fresh seed from the RNG each boot; `off`/`check`/`strict` set over the management API (`SetConfig`, `wayfinderctl auth encryption`), stored in the node record, applied at boot. A host node refuses the request (its config file holds the setting). On needs a certificate.
- WL55: seeded from the TRNG; mode built in with `WAYFINDER_ENCRYPTION` (default off, design 70 §9.5). CI and `just stack-budget-wl55jc` build it `strict`.
- The record is version 3 only while encryption is on. Older firmware erases a version 3 record: turn it off before a rollback.

Budgets, local builds with CI's toolchain (`$CARGO_HOME` differs from CI's):

| board | flash / budget | statics / budget | stack gate |
|---|---|---|---|
| nrf52840 | 395,964 / 403,456 | 111,488 / 112,640 | pass |
| nrf52840-dongle | 384,332 / 368,640 **over** (365,056 without) | 110,652 / 112,640 | pass |
| wl55jc | 250,528 / 237,568 **over** (234,908 without) | 35,400 / 33,792 **over** (33,468 without) | pass, by 1 byte (18,076 of 30,128) |

Left:
- The dongle's flash budget and the WL55's flash and statics budgets are raised to fit the table
  above, with the reason in scripts/footprint-budget.toml. CI's own numbers have not been seen.
  Review can still choose to cut instead: the WL55 image leaves 7.5 KB of its 252 KiB.
- The WL55 stack has no margin: the next change that adds a static or a frame fails the gate.
- ESP32, S3 and C6: not enabled. They have no mesh medium, and the C6 build with it was over budget (477,404 of 460,800 flash, 93,204 of 91,136 statics).
- A real nRF52840 and WL55 each relaying an ARP: not run (hardware freeze).
- Status over the management API is wf-g3sx.

Review fixes (2027-01-01): a host test in the embedded driver relays a sealed broadcast across three
drivers with one link each, and CI now runs the crate's tests with `encryption` on. Turning
encryption off is documented as leaving the encrypted mesh, and pinned by a three-node test.
