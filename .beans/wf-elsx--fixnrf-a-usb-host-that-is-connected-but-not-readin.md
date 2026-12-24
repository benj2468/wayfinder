---
# wf-elsx
title: 'fix(nrf): a usb host that is connected but not reading parks the whole driver loop'
status: todo
type: bug
priority: high
tags:
    - area::embedded
    - area::driver
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced.** No failing test: `libs/wayfinder-nrf` builds only for the board, so this needs a dongle.

**Where.** `libs/wayfinder-nrf/src/usb_link.rs:307`, `UsbNcmLink::send`.

`write_packet` waits until the host reads the endpoint, with no deadline. The driver awaits `send_on` outside its `select`, so 802.15.4 receive, OGMs and management replies all stop until the host reads or the cable is pulled.

**Case, not checked on a board.** Plug in a dongle, `ip link set <if> down` on the host, wait about 20 s, then `wayfinderctl --serial ... logs`. A laptop that suspends while powering the port is the same.

**Smallest fix.** Mirror the receive side: a task owns the `Sender` and drains a small channel, and `send` does `try_send`. A bare `with_timeout` can cut an NTB in half. The WL55 radio task had this class of bug and got deadlines (#76).
