---
# wf-e60p
title: 'fix(auth): accept next-hop challenges padded by an ethernet card'
status: completed
type: bug
priority: high
tags:
    - area::auth
    - effort::S
created_at: 2026-12-27T00:40:00Z
updated_at: 2026-12-27T00:40:00Z
---

🤖 Found while testing WireGuard (wf-w1rg) between virtual machines with emulated network cards.

An Ethernet frame is at least 60 bytes, so a card pads a shorter one, and a `RawL2` link passes the padding up. A next-hop challenge is 56 bytes. The auth tag is looked for at the end of the frame, so with 4 padding bytes behind it a genuine tag fails. No neighbor ever proves itself, and with auth on **the mesh has no routes over a real card**. Adverts still arrive, so the neighbor is visible while no traffic passes.

The integration tests missed it because `veth` pairs and in-memory links do not pad.

**Seen:** three nodes in a line, auth on, emulated cards. In 60 s the two ends never found each other. Each node logged `dropping directed frame with an invalid tag` for the challenge and `no usable route to originator, OGM not re-flooded`. The same setup over `veth` has routes in 5 s.

**Left as is:** a `ping` with a 1 or 2-byte body is padded too, and nothing in it says where the body ends. The default is 16 bytes, which is long enough.

## Summary of Changes

`strip_directed` cuts a next-hop challenge to its fixed size before it looks for the tag. Nothing changes on the air.
