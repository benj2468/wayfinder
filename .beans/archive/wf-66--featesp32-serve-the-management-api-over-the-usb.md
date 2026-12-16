---
# wf-66
title: 'feat(esp32): serve the management API over the USB-serial UART'
status: completed
type: feature
priority: normal
tags:
    - 'area::embedded'
    - 'effort::M'
created_at: 2026-09-28T04:44:28Z
updated_at: 2026-09-28T04:44:30Z
---

> Imported from GitLab wf-64, opened 2026-09-13, closed 2026-09-15.

Serve the management API from `bins/wayfinder-esp32`, so `wayfinder-tui`,
`wayfinderctl` and `wayfinder-web` can reach the board — and so its logs,
routing table and alarms are readable at all on a part with no debug probe in
the picture.

`libs/wayfinder-server`'s `embedded` framing and
`wayfinder_embedded_driver::Driver::run_with_mgmt` already exist and are
transport-agnostic over any `embedded_io_async` byte stream;
`wayfinder_client::connect_serial` is the host half. This ticket is the
transport and the `NodeStore` wiring, not new protocol.

## The USB question, answered

**The original ESP32 has no USB peripheral at all** — no USB-OTG (that is the
S2/S3) and no USB-Serial-JTAG (C3/C6/H2/S3). What a dev board exposes is UART0
through an external CP2102/CH340 bridge. So there is no CDC-ACM to imitate the
nRF's `usb_mgmt.rs` with, and no way to get one on this silicon.

The host-visible outcome is the same regardless: a serial port, driven with
`wayfinderctl --serial /dev/ttyUSB0`. What differs is that UART0 is *also* where
`esp-println` writes the boot log, so the two cannot share it — either the
management API takes UART0 and logging moves to UART1 on spare GPIOs (or to the
`GetLogs` ring only), or the reverse. That choice is the design content here.

On an ESP32-**C6** or **S3** this becomes a real CDC-ACM device through
esp-hal's `UsbSerialJtag` with no bridge and no UART spent — worth recording as
the reason a second ESP32 variant might earn its own board crate.

## Seams to fill

- A `embedded_io_async` UART transport (`esp_hal::uart::Uart` in async mode).
- **`NodeStore`** (`wayfinder_embedded_driver::NodeStore: wayfinder_server::SettingsStore`),
  which is what `run_with_mgmt` persists through — depends on wf-67.
- The authentication posture already decided for the nRF's mgmt port: it is
  unauthenticated *by decision* (wf-59), not by accident; this port inherits that
  and should say so where a reader will find it.

## Done when

`wayfinderctl --serial <port> get-routes` answers from the board, and a
`SetAuth` over that port survives a reset (with wf-67).

---

_Migrated from GitHub issue [#66](https://github.com/benj2468/wayfinder/issues/66), opened by benj2468._
