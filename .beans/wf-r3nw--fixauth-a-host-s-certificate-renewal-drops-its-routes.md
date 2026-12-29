---
# wf-r3nw
title: 'fix(auth): a host''s own certificate renewal drops every route it holds'
status: completed
type: bug
priority: normal
tags:
    - area::auth
created_at: 2026-12-22T20:18:35Z
updated_at: 2026-12-22T23:55:43Z
---

A host node that renews its own certificate stops carrying traffic until it has relearned the mesh. The key, address and trust anchor are all unchanged; only the certificate's dates move.

**Cause.** The host driver installs the renewed certificate through `RouterAdapter::set_auth` (`libs/wayfinder-driver/src/driver.rs`), which calls `CentralRouter::set_auth`. That is the path for a *new* credential, so it starts an empty `OgmAuth` (no neighbour certificates or keys) and calls `batman.reset()`. A certificate renewed over the mesh takes another path: `libs/wayfinder/src/auth/renewal.rs` replaces `self.cert` in place and keeps the rest, so by reading it should not have this problem (not measured).

**Reproduced** on `main` at `0084d014` with a temporary test on `wayfinder-tick-driver`: four authenticated nodes in a chain, no packet loss, `i_min` 1 s and `i_max` 16 s. After 200 s one node gets a new certificate for the same key through `CentralRouter::set_auth`. Node 0 sends node 3 a frame every 250 ms for 120 s (480 frames).

| Renewed node | Delivered | Last silent slot |
|---|---|---|
| none (control) | 480 | none |
| 0 (sender) | 419 | 15 s |
| 1 (relay) | 419 | 15 s |
| 3 (receiver) | 452 | 6.75 s |
| 1 (relay), lazy certificates on | 331 | 37 s |

Lazy certificates make it worse because the node must relearn everyone's certificate from beacons or within design 39's request budget. §5.4 there covers neighbours learning a renewed member, not a renewed host having to relearn the mesh.

The test drives the router directly, not a running `wayfinder-tap`. Both pieces are old: the reset dates from 2026-06-26 and host renewal from 2026-09-07.

**Fix direction.** When the installed credential has the same identity key and the same trust anchor, swap the certificate in place, as `renewal.rs` does, and re-arm the full-certificate announcement. Keep the full reset for a changed key or anchor. Check the rest of what `set_auth` does on install still happens: carried revocations and the self-revocation latch (wf-131), and the nonce session (design 51).

**Test:** the chain above with a renewed relay loses no frame; a changed key or anchor still resets.

## Summary of Changes

`CentralRouter::set_auth` (`libs/wayfinder/src/lib.rs`, the early return at
the top) now swaps a same-identity credential in place: when the installed
state has the same identity key, certified address, agreement key and trust
anchor (`OgmAuth::is_same_identity`, `libs/wayfinder/src/auth/renewal.rs`),
it takes only the new certificate and renewal authority
(`OgmAuth::adopt_renewed_credential`), re-arms the full-certificate
announcement, re-judges a held self-revocation against the new certificate,
and keeps routes, neighbour keys, proofs, revocations and the nonce session.
A changed key or anchor, or a node latched under its own revocation, still
takes the full reset.

Called on a host by the renewer's install, `adapter.set_auth(…)` at
`libs/wayfinder-driver/src/driver.rs:1987`, which reaches
`CentralRouter::set_auth` through `RouterAdapter::set_auth`
(`libs/wayfinder-server/src/adapter.rs`, `self.router.set_auth(auth)`). A
management `SetAuth` with the same identity, on a host or a board, takes the
same adapter path.

Tests: `a_relay_renewing_its_own_certificate_keeps_routing` and
`a_credential_under_another_anchor_still_resets_routing`
(`libs/wayfinder-test/src/integration_tests.rs`);
`a_renewal_in_place_keeps_the_generation_and_the_list`
(`libs/wayfinder/src/auth/revocation.rs`).
