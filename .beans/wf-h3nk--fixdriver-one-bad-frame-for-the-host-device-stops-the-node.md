---
# wf-h3nk
title: 'fix(driver): one frame the host device refuses stops the whole node'
status: completed
type: bug
priority: critical
tags:
    - 'area::driver'
    - 'type::security'
created_at: 2026-12-22T04:05:00Z
updated_at: 2026-12-22T04:05:00Z
---

Found by reading the host driver, then reproduced on the real `wayfinder-tap` binary with a kernel TAP.

**What happened.** `dispatch` passed an error from the local device's `send` out of the event loop with `?`. `Driver::run` returned it, and the process exited with status 1. Two ways to get there:

- **A short inner frame.** A kernel TAP answers a frame under 14 bytes with `EINVAL`. A `Bcast` proves no membership (the documented scope limit in `wayfinder::auth`), so anyone able to put one frame on a link could stop the node. Reproduced with `auth:` configured and `require_auth: true`: a broadcast with a 5-byte inner frame ended the process, one with 60 bytes did not.
- **The interface going down.** With the TAP administratively down, the next broadcast delivered to it failed with `EIO` and ended the process.

## Summary of Changes

`send_to_host` drops an inner frame shorter than an Ethernet header before the device sees it. Any other failure costs that frame, a `trace!` and a coalesced `LinkErrors` alarm on the node itself, never the loop.
