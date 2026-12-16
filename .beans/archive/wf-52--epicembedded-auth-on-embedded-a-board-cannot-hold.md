---
# wf-52
title: 'epic(embedded): auth on embedded — a board cannot hold a membership credential today'
status: completed
type: bug
tags:
    - 'area::auth'
    - 'area::embedded'
    - needs-design
    - 'type::security'
created_at: 2026-09-28T04:42:59Z
updated_at: 2026-09-28T04:43:03Z
---

> Imported from GitLab wf-50, opened 2026-09-01, closed 2026-09-12.

Umbrella for making mesh membership auth actually work on a bare-metal node.
Split into tasks below; this issue holds the shared analysis so each one does
not re-derive it.

## The finding

**No board runs auth at all.** There are zero references to `OgmAuth`,
`set_auth`, `TrustAnchor` or `MembershipCert` in `libs/wayfinder-nrf/src`,
`libs/wayfinder-embedded-driver/src`, or any of the three board binaries. The
only `auth` string in the nRF crate is the word "authoritative" in a doc
comment. Boards do configure the auth *table capacities*
(`in_flight_cert_requests: 4`, `libs/wayfinder-nrf/src/lib.rs:58`) — the seats
are set out, nobody sits in them.

That matters because the project's stated premise is that the *same* routing
code runs on an MCU and on a Linux gateway. For authenticity it currently does
not: `require_auth` is a host-side story.

## Why it cannot simply be switched on

Three independent blockers, each verified in `main`:

1. **No wall clock.** `set_time` has exactly one production caller — the host
   tokio driver (`libs/wayfinder-driver/src/driver.rs:569`), fed by an
   `AuthClock` with a trusted/untrusted gate. `wayfinder-embedded-driver` has
   no `now_unix` anywhere, so a board sits at `now_unix == 0` permanently.
2. **At `now_unix == 0`, every real certificate is rejected.** `verify_cert`
   has no zero-clock bypass: `if now_unix < not_before { return
   Err(NotYetValid) }` (`libs/wayfinder-auth/src/cert.rs:303`), and a real CA
   stamps `not_before = self.now_unix()`
   (`libs/wayfinder-server/src/authority.rs:633`). So a board handed a genuine
   cert would refuse it. **This is not covered by any test**, because every
   fixture issues with `not_before = 0`.
3. **Nowhere to keep a credential.** `wayfinder-embedded-driver`'s
   `identity.rs` persists only the `Mac`, and its module header explicitly
   defers keypair/enrolment-cert storage as "its own, separate design problem"
   (sealed storage, rotation) per `docs/design/implemented/04-generic-durable-store.md`
   §2's non-goals.

## Knock-on: host-only security fixes

Auth hardening lands on the host path and is silently inert on a board. The
first example is the live-identity lock from wf-50 — `identity_conflict` returns
`false` outright when the clock is unset
(`libs/wayfinder/src/auth.rs:2170`). That is latent rather than exploitable
*because* there is no auth on embedded to attack, but it is the shape of the
problem: every future rule keyed on certificate validity inherits it.

## Not in scope

Host- and CA-side auth work: wf-18, wf-34, wf-35, wf-39, wf-43.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Closing the epic: all four children are done and the finding no longer holds. **Boards run auth.**

Each of the three blockers this issue verified in `main` has been removed:

1. **No wall clock** → design 20 (`a2d2cb5`). The dependence was removed rather than the clock made trustworthy: `Clocked` is three-valued (`At`/`AtLeast`/`Unknown`) and every site that overloaded `now_unix == 0` now asks a predicate that states what it can prove. A board holds a monotone floor, which proves expiry and never earliness. wf-53.
2. **Every real certificate rejected at zero** → the same design, plus `install_anchor` carrying `installer_unix.max(cert.not_before)`, so the credential and the time arrive in one act. The gap that hid this — every fixture issuing with `not_before = 0` — is closed by a parameterised `cert_for(keypair, not_before)` and by design 20's claims being re-asserted on real RC-oscillator hardware in `libs/wayfinder-hil/tests/clock.rs`. wf-53.
3. **Nowhere to keep a credential** → design 22 (`7e91bb5`). One durable record holding seed, credential and clock checkpoint, with `DurableStore` grown `scrub`/`erase` so rotation does not leave the old private key in the spare A/B page. wf-54.

And the thing the epic existed for: `OgmAuth` is constructed on a board from that record (`libs/wayfinder-embedded-driver/src/lib.rs:705-757`), enrolment is `SetAuth` over the management port with no second path invented, and two boards certified under one authority see and reach each other over real RF in both directions (`libs/wayfinder-hil/tests/interop.rs`). wf-55.

The **knock-on** this issue named — host-only auth rules going silently inert on a board — is closed with it. The example given, wf-50's live-identity lock, is now gated on `judges_windows()` rather than a zero clock and is live on any anchored board; see wf-56. Future rules keyed on certificate validity inherit the posture, not the hole.

One thing the epic did not anticipate, found on the way: a board's MAC came from FICR, so no certificate could name the address it routed under (wf-60). Fixed in design 22 by deriving the address from the identity seed — without it the rest of this work would have stored credentials a peer was right to refuse.

**Remaining follow-on, not a reopen:** wf-59 — the board's management port takes `SetAuth`/`SetTime` with no authorization. That is a *consequence* of this epic succeeding: before design 20 the credential-install path over that port was inert because an unclocked board rejected every real certificate. It now works, which is what makes the missing gate worth deciding on. Tracked there.

---

_Migrated from GitHub issue [#52](https://github.com/benj2468/wayfinder/issues/52), opened by benj2468._
