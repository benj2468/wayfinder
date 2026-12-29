---
# wf-70
title: 'feat(esp32): onboard the ESP32 as a full mesh node'
status: todo
type: feature
priority: normal
tags:
    - effort::L
    - agent::firmware
    - area::embedded
created_at: 2026-09-28T04:44:42Z
updated_at: 2026-12-28T03:35:56Z
---

> Imported from GitLab wf-68, opened 2026-09-13.

`bins/wayfinder-esp32` boots on hardware and prints (MR GitLab !193), and the devShell
now carries the Xtensa toolchain `espup` installs. What it does not do is route:
the crate links `wayfinder-version` and nothing else of wayfinder.

This tracks the work that turns it into a node, on the same path the nRF and
STM32 boards took. Each part is its own issue because each fills a different
seam and is separately reviewable:

- [x] wf-64 — the routing core: a `Clock`, an executor, an allocator and a
  capacity profile, so `wayfinder_embedded_driver::Driver` runs here.
- [x] wf-68 — an `esp-println` text sink in `wayfinder-log`, because RTT (the
  other `no_std` sink) needs a debug probe this board's bring-up does not use.
- [ ] wf-65 — the mesh interface: a `LinkT` over ESP-NOW, which addresses peers by
  6-byte MAC and broadcasts natively, so an OGM flood is one send.
- [x] wf-67 — durable state in flash, so an identity and a membership certificate
  survive a reset.
- [x] wf-66 — the management API over the serial bridge, which is how the board is
  observed and enrolled at all.
- [ ] wf-69 — a host-tethered mesh link over that same bridge. Filed to record a
  finding, not to schedule work; see below.

## Two facts that shape all of it

**The original ESP32 has no USB peripheral.** No USB-OTG (that is the S2/S3),
no USB-Serial-JTAG (C3/C6/H2/S3). A dev board's USB port is an external
CP2102/CH340 bridge on UART0. So there is no CDC-ACM management port and no
CDC-NCM mesh interface to copy from `libs/wayfinder-nrf` — everything
host-facing here is a byte stream over one contended UART, and wf-66, wf-68 and wf-69
are competing for it. On an ESP32-C6 or S3 the nRF's USB design transfers
directly, which is the strongest argument for a second ESP32 variant later.

**RAM is the binding constraint, and it is already committed.** The hello-world
image reports 194 KB of `.bss` against 320 KB of DRAM before any wayfinder state
exists, and ESP-NOW brings the Wi-Fi stack on top of that. wf-64's capacity
profile and wf-65's radio share one budget, so the measurement belongs at the
front of wf-64 rather than after a link failure.

## Order

wf-64 first (nothing else is observable without a router to observe), then wf-68 and
wf-66 together since they contend for the same UART, then wf-67, then wf-65. wf-69 last
or never.

## GitHub discussion

### benj2468 — 2026-10-18

Status check, 2026-10-18: everything on this list except the mesh medium is on `main`. The board serves the management API over UART0 (`run_with_mgmt`), keeps a durable identity minted from the SAR-ADC TRNG, enrolls over `SetAuth`, and restores its stored credential. What's left is wf-65 (ESP-NOW). wf-69 (host-tethered serial link) is optional; its own text suggests an S3/C6 instead. Until wf-65 lands the board routes over nothing (every interface is `MeshLink::Absent`).

---

_Migrated from GitHub issue #70 (deleted after the move to beans, 2026-12-15), opened by benj2468._
