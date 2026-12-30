---
# wf-a4z6
title: 'fix(routing): a link that accepts no data still advertises routes on it'
status: completed
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-28T03:54:35Z
updated_at: 2026-12-30T15:50:52Z
---

🤖 **routing-engineer**: found while fixing wf-3fh2. From reading the code, not reproduced.

With `rx_data` off and `tx_ogm` on, a node re-floods OGMs onto a link and drops the data that comes back on it (`handle_batman_frame` in `libs/wayfinder/src/lib.rs`). A neighbour there may route through this node although another way works. It is the mirror of wf-3fh2, on the receiving side.

Turning `tx_ogm` off on the same link avoids it today. A fix has to choose what such a link still announces: this node's own OGM says that it exists, but also attracts data for it.

## Summary of Changes

A link with `rx_data` off no longer carries re-floods of others' OGMs: `CentralRouter::link_may_tx` gates `Ogm` on `tx_ogm && rx_data` (libs/wayfinder/src/lib.rs, the `link_may_tx` match), and keeps `OgmEcho` on `tx_ogm` alone. Every shell sends a re-flood through that gate: `plan_dispatch`'s `Egress::Auto` fan-out (libs/wayfinder-driver-core/src/lib.rs, the `link_may_tx(idx, pkt_type)` check) and a paced re-flood in `CentralRouter::poll_reflood`, which now asks for the echo's own gate. The node's own OGM is still sent there (driver-core `poll_due_ogms` checks `tx_ogm` alone), so its neighbours see it, and data they send it on that link is dropped as configured. Pinned by `a_link_that_accepts_no_data_advertises_no_route_through_it` (wayfinder-test) and `rx_data_off_withholds_refloods_but_not_echoes`.
