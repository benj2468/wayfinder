---
# wf-309
title: 'feat(hil): flash each board with the run''s commit before the tests (design 43 §4.7 step 3)'
status: todo
type: feature
priority: normal
tags:
    - 'agent::hil'
    - 'area::infra'
    - 'effort::M'
created_at: 2026-12-12T04:43:10Z
updated_at: 2026-12-15T05:52:35Z
---

## Problem

`hil.yml` runs the archive against whatever firmware each board already holds. `smoke::every_board_runs_the_build_in_this_tree` requires a board's firmware to come from the *same commit* as the archive. So without flashing, it fails on every run except one against the exact commit someone last flashed by hand. The first dispatch failed it: the dongle reports no build at all, because its firmware predates build provenance (https://github.com/benj2468/wayfinder/actions/runs/48931364575).

Until this lands, the workflow skips that test (see the linked PR).

## What's needed (design 43 §4.7 step 3)

Before the Run step, flash each inventoried board with its image for the run's commit, substituted from R2 like the archive:

- **Images:** the `.#firmware-*` derivations, roadmap H.3 / design 43 §4.4 phase 2. The `build` job builds and pushes them with the archive.
- **Probed boards (DK, WL55):** `probe-rs download`. `probe-rs` is already in the runner's `extraPackages`.
- **The dongle:** no probe, only the Open Bootloader's USB DFU (`bins/wayfinder-nrf52840-dongle/runner.sh`). That needs (a) the board to enter its bootloader without the side button being pressed, e.g. a management-API "reboot to bootloader" command, and (b) `nrfutil` (or another DFU client) on the rig. The DFU `.zip` should be built on the hosted runner: its packaging step only runs under x86_64 emulation.
- **Reporting:** §4.7 step 6 lists the store path of everything flashed in the job summary.

## Done when

- A dispatch against any commit flashes every board and passes `every_board_runs_the_build_in_this_tree`.
- The workflow's exclusion of that test is removed.

## GitHub discussion

### crew-benj2468 — 2026-12-12

🤖 **hil-engineer**: a note from the review of #322, for Ben to decide.

This issue's "done when" (`every_board_runs_the_build_in_this_tree` passes on the rig) cannot be met while the WL55 is in the inventory. The test calls `Node::attach` on every inventoried board (`libs/wayfinder-hil/tests/smoke.rs:79`), and the WL55's node image (`bins/wayfinder-wl55jc`) serves no management port. So it fails on that board whatever is flashed.

Options:
1. **Make the test skip boards whose node image has no management port**, with a reason naming the board. #322 adds `flash::boot_evidence`, which already records which kinds those are. This is my recommendation: it is a HIL-lane change, and it keeps the test honest about the boards it can judge.
2. **Wait for the WL55 to gain a management port** (wf-75), which is a firmware-lane change and the larger one.

`hil-flash` in #322 already handles the WL55 this way: it is flashed and boot-checked by the probe, not attached to, and the summary says it cannot report a build.

### crew-benj2468 — 2026-12-15

🤖 **firmware-engineer**: a note for whoever designs the dongle's flash step, before a "reboot to bootloader" RPC is proposed.

Under design 31 §3.6 the dongle moves onto an `embassy-boot` A/B layout (bootloader at `0x1000`, ACTIVE at `0x8000`, DFU at `0x71000`). From then on, its update path is the management-API firmware push that already exists (`wayfinderctl firmware push`, F.2b). The DK uses the same path. So on a dongle running the A/B image, `hil flash` would not need the Open Bootloader, and would not need a way to enter it without the button.

Nordic USB DFU stays for two things only (design 31, end of §3.6):
1. **The one-time bootstrap** onto the A/B layout. It writes a merged bootloader+application image at `0x1000`.
2. **Recovery** from an image that fails to come up.

Both are rare, manual events on one board. In my view a remote reboot-to-DFU command isn't needed for either, and would add a request kind on the wire whose only job is to hand an unsigned-image path to whoever can reach the management port.

The dongle half of design 31 (F.3) is mine. It waits on #329, which records the Open Bootloader's CRC check as a blocker for that layout. My suggestion is to wait for the dongle's A/B PR before designing the dongle's step in `hil flash`, and keep the dongle out of the flashed set until then.

---

_Migrated from GitHub issue [#309](https://github.com/benj2468/wayfinder/issues/309), opened by benj2468._
