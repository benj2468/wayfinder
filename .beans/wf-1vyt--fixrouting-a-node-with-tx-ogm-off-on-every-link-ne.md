---
# wf-1vyt
title: 'fix(routing): a node with tx_ogm off on every link never ages out its routes'
status: completed
type: bug
priority: high
tags:
    - area::routing
    - area::driver
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:31:10Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `a_departed_node_ages_out_with_tx_ogm_off` in `libs/wayfinder-tick-driver/src/lib.rs`.

**Where.** `libs/wayfinder-driver-core/src/lib.rs:1031`, `poll_due_ogms`.

`router.poll` is called only when `tx_ogm` is on, and it is the only periodic caller of `purge_stale`. It also drives `apply_self_revocation`, `link_quality.retain_live` and `expire_silent`. `features.rs` documents the ground station and the read-only tap as uses of `tx_ogm: false`.

**Case.** An originator is heard through four relays that then leave. The dead paths fill its four slots, so a fifth, working relay is never admitted and the originator stays unreachable. Departed nodes also stay in the routing table the management API shows.

**Smallest fix.** Move the maintenance out of `poll` into its own router method, and call it for each due interface before the `tx_ogm` check.

Related: wf-230, which assumes stale paths do age out.

## Summary of Changes

A due interface with `tx_ogm` off now runs `CentralRouter::poll_silently`: the upkeep `poll` does, without an OGM. That ages out routes and link-quality rows, and acts on a held self-revocation.
