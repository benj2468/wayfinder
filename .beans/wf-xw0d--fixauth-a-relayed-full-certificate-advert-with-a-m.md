---
# wf-xw0d
title: 'fix(auth): a relayed full-certificate advert with a multicast group does not fit ble'
status: completed
type: bug
priority: normal
tags:
    - area::auth
created_at: 2026-12-25T21:37:45Z
updated_at: 2026-12-25T21:37:45Z
---

A relayed full-certificate advert that carries one joined multicast group is 280 B: 260 B, plus 10 B for the group and 10 B for the relay's own record. BLE takes 270 B, so its link refuses the advert whole, and the node's neighbours over BLE learn no route to its origin.

**Not a regression.** The link refused it before design 45 too, and counts each refusal. Design 68 takes revocations out of a relayed advert, and here there is nothing left that a relay may cut: the certificate, the signature and the groups are the origin's.

**Where the sizes come from:** design 45 §1 and `ogm_floor`. Worked out, not measured on a running mesh. Found by the principal-engineer in review of PR 585.

**What helps today:** lazy certificates, which `wayfinder-tap` recommends at startup on a BLE link.

## Summary of Changes

An OGM too long for its link carries the certificate or the groups, in turn, on the node that sends it and on every relay (design 45 §3.7). One that left its groups out says so in the version byte of its signature record, and receivers keep the groups they know.

Simulated over a BLE hop with one group each: 99.6% of routes across it instead of 20%.
