---
# wf-69
title: 'feat(esp32): a host-tethered mesh link over the serial bridge'
status: draft
type: feature
priority: low
tags:
    - 'area::driver'
    - 'area::embedded'
    - 'effort::L'
    - needs-design
created_at: 2026-09-28T04:44:40Z
updated_at: 2026-09-28T04:44:40Z
---

> Imported from GitLab wf-67, opened 2026-09-13.

The other half of "reach the ESP32 over its USB cable": not the management port
(wf-66) but a **mesh link**, so a tethered ESP32 routes for the host it is
plugged into — the analogue of `libs/wayfinder-nrf`'s `usb_link.rs`, which
presents a CDC-NCM USB Ethernet function as a mesh interface.

## What is actually possible here

**Not CDC.** The original ESP32 has no USB peripheral (see wf-66), so there is
no CDC-NCM function to present and no way to add one on this silicon. What
exists is UART0 through the board's CP2102/CH340 bridge, which means a mesh link
over a **byte stream**, not over USB Ethernet: framing plus
`libs/wayfinder-link-utils` fragmentation, with a `FrameIo`/serial carrier on
the host side.

That makes this the most speculative of the ESP32 tickets, and it is filed to
record the finding rather than to schedule the work:

- The bridge UART is a scarce resource already contended by wf-66 and wf-68.
  A third consumer means UART1 on spare GPIOs and a second cable.
- Its value overlaps ESP-NOW (wf-65) almost completely for a board sitting
  next to its host, and a tethered-dongle posture is exactly what the nRF52840
  dongle already serves.
- On an ESP32-S3 or C6 the picture changes: real USB, `UsbSerialJtag` or OTG,
  and the nRF's CDC-NCM design transfers directly. That, not this chip, is
  where a USB mesh link belongs.

## Done when

Either a UART-framed link carries mesh frames between a host `wayfinder-tap`
and the board, or this is closed in favour of doing it on S3/C6 silicon — with
the decision written down.

---

_Migrated from GitHub issue [#69](https://github.com/benj2468/wayfinder/issues/69), opened by benj2468._
