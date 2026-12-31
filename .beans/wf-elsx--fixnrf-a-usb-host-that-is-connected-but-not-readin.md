---
# wf-elsx
title: 'fix(nrf): a usb host that is connected but not reading parks the whole driver loop'
status: completed
type: bug
priority: high
tags:
    - area::embedded
    - area::driver
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-25T21:29:52Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced.** No failing test: `libs/wayfinder-nrf` builds only for the board, so this needs a dongle.

**Where.** `libs/wayfinder-nrf/src/usb_link.rs:307`, `UsbNcmLink::send`.

`write_packet` waits until the host reads the endpoint, with no deadline. The driver awaits `send_on` outside its `select`, so 802.15.4 receive, OGMs and management replies all stop until the host reads or the cable is pulled.

**Case, not checked on a board.** Plug in a dongle, `ip link set <if> down` on the host, wait about 20 s, then `wayfinderctl --serial ... logs`. A laptop that suspends while powering the port is the same.

**Smallest fix.** Mirror the receive side: a task owns the `Sender` and drains a small channel, and `send` does `try_send`. A bare `with_timeout` can cut an NTB in half. The WL55 radio task had this class of bug and got deadlines (#76).

## Summary of Changes

A task owns the USB writes, spawned at `libs/wayfinder-nrf/src/usb_link.rs:326`. `UsbNcmLink::send` (`:348`) leaves the frame in a queue of four and returns at once, so a host that does not read costs only the frames meant for it. While it does not read, each of those is a `MediumBusy`: counted, with an alarm once it lasts. With no host at all, frames are dropped quietly as before.

Needs a run on a dongle before it is merged; the pull request has the steps. Nothing on the host can build this crate, so no test covers it.
