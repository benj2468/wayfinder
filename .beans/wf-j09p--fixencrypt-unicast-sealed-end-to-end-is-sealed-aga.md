---
# wf-j09p
title: 'fix(encrypt): unicast sealed end to end is sealed again hop by hop'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T16:41:37Z
updated_at: 2027-01-01T16:41:37Z
---

Design 70 §3.1: nothing is encrypted twice. With the end-to-end and hop-by-hop halves merged, a BATMAN unicast whose inner type is 0x88B6 is still sealed on every hop: 27 B and a cipher pass per hop for nothing, and 61 B of overhead in all. wayfinder-driver-core's carries_user_data must skip it, on send and on the strict-mode receive check. Settle first what a relay does with a frame that only claims to be sealed. The TAP's default MTU in wayfinder-tap leaves room for both until then.
