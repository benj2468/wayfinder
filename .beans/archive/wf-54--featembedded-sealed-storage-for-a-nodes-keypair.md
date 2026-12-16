---
# wf-54
title: 'feat(embedded): sealed storage for a node''s keypair and membership certificate'
status: completed
type: feature
priority: normal
tags:
    - 'area::auth'
    - 'area::embedded'
    - 'effort::M'
    - needs-design
created_at: 2026-09-28T04:43:11Z
updated_at: 2026-09-28T04:43:17Z
---

> Imported from GitLab wf-52, opened 2026-09-01, closed 2026-09-12.

Child of wf-52. Blocked on the time source (task 1) only for end-to-end use; the
storage design itself can proceed in parallel.

## What

A board has nowhere to keep a membership credential.
`libs/wayfinder-embedded-driver/src/identity.rs` persists **only** the `Mac`,
and says so deliberately — its module header calls node identity growing secret
material (a keypair / enrolment cert) "its own, separate design problem",
pointing at `docs/design/implemented/04-generic-durable-store.md` §2's
*non-goals*, because secret material has handling concerns a plain-`Mac` codec
does not give for free.

This task is opening that door.

## Why it needs design

The existing `DurableStore` guarantee is *atomicity* — a reader never sees a
torn old/new blob. Secret material needs more, and none of it is free on the
targets in this repo:

- **Confidentiality at rest.** An nRF52840's internal flash is readable by
  anyone with a debug probe unless APPROTECT is engaged, and a dongle has no
  probe header at all — so the two boards have different threat postures for
  the same code.
- **Rotation.** A cert expires and is reissued; the old private key must not
  linger in a spare A/B page. `FlashStore`'s two-page ping-pong keeps the
  previous blob *by construction*, which is exactly wrong for a secret.
- **What a factory reset means**, and whether a node can be re-enrolled without
  physical access.

## Done when

- A design doc covers at-rest handling, rotation and erasure for the keypair and
  the membership certificate, on both nRF flash and whatever the STM32 uses.
- `wayfinder-storage` grows whatever that needs, or the doc records why the
  existing `DurableStore` is sufficient.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-09.

**Constraint discovered on hardware: the seed this issue persists is also what fixes the board's address.**

Found by the new HIL rig against a real DK — see wf-60 and its correction note.

Today `libs/wayfinder-nrf/src/identity.rs` derives the node's MAC from FICR and persists **a MAC**. There is no seed on the board, and the adapter's `NodeIdentity { seed, cert, trust_anchor }` persistence is not wired there. That makes the nRF board the only identity in the workspace that is not seed-derived, and it is why a board currently accepts a credential naming a MAC it does not route under.

Since design 09 §5 a certificate's MAC *is* the address its identity key derives, and `wayfinder-tap` already complies (`load_keypair(seed_path)`, address = `keypair.derived_mac()`). `adapter.rs`'s own refusal message spells out the remedy: *"Restart it on a build that derives its MAC from its seed, so it comes up under the certified address."*

So this issue should persist a **seed** and let the MAC fall out of it, rather than persisting a MAC alongside a credential — otherwise the two can disagree and the board keeps the defect in a durable form.

Three things to carry into the design:

1. **Do not seed the key from FICR.** The device ID is a 64-bit factory value and is not secret, so a FICR-derived private key is derivable by anyone who knows the chip's ID. First boot should generate a random seed (the nRF52840 has an RNG) and persist it. FICR can remain the pre-provisioning address for a board with no identity yet — such a board cannot hold a credential anyway, so `from_ficr`'s stated purpose (stable, unique, no provisioning step) survives.
2. **The address changes on the next boot, not at `SetAuth` time.** `CentralRouter::self_ident` is set in `new` with no setter, and a mid-flight MAC change is a topology event — every peer holds the old originator. This matches the host's behaviour and is what the design already specifies.
3. **Design 20 §4.5 already constrains this blob**: the clock checkpoint must be persisted in it, written, loaded and erased with the credential. The seed makes three things in one blob, all with the same lifetime.

A useful consequence: once the board is seed-derived, its natural enrollment path is the empty-seed *certify the identity I already have* branch, which **does** check the certificate's MAC against the node's. The guard that would have caught wf-60 already exists; it just does not apply to a node whose address is not derived from its key.

Testable on hardware once landed — `libs/wayfinder-hil`'s `a_reset_returns_the_board_to_unknown` is written to fail loudly when a credential starts surviving a reset without a clock checkpoint, and its doc comment says so.

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Done — design 22 (`docs/design/22-embedded-node-record.md`), landed as `7e91bb5` ("feat(embedded): give a bare-metal node a durable seed, credential and clock checkpoint").

Against the done-when:

- **The design doc exists** and covers the three things this issue said needed deciding before code: at-rest handling (§4.7, §6.2), rotation (§4.4), erasure (§4.4), plus §11 recording what the implementing session actually decided and where it deviated.
- **`wayfinder-storage` grew what that needed.** `DurableStore` gained `scrub` and `erase` — the direct answer to this issue's sharpest point, that `FlashStore`'s A/B ping-pong *keeps the previous blob by construction*, which is exactly wrong for a secret. `FlashStore::scrub` erases the non-current page; `erase` erases both. `erase` is deliberately not defaulted, so a new medium has to state its answer rather than silently inherit a no-op (§4.4), and it has a caller from day one: an undecodable stored record recovers by `erase()` then minting fresh.
- **Rotation stays atomic.** §4.4 tables the crash points — `save(new)` then `scrub` means a reader sees either the old or the new blob at every interruption, never a torn mix.
- **Confidentiality at rest** is scoped honestly rather than claimed: §4.7 and §6.2 record that a debug probe defeats this and that APPROTECT is the mechanism, which differs per board (the dongle has no probe header at all) — the issue's own framing, kept rather than papered over.

One thing the issue did not anticipate and the design resolved: the board's address is now derived from the identity seed rather than FICR (§2.2, GitLab wf-60). Without that no certificate could name the address a board routes under, so the credential storage would have been useless even once stored.

Hardware coverage: `libs/wayfinder-hil/tests/clock.rs` (credential and floor survive a reset) and `libs/wayfinder-hil/tests/fresh_board.rs:150` `a_fresh_board_mints_a_seed_that_is_not_its_board_id`.

---

_Migrated from GitHub issue [#54](https://github.com/benj2468/wayfinder/issues/54), opened by benj2468._
