---
# wf-g5ub
title: 'feat(auth): send revocations one hop, only to neighbours that lack them'
status: in-progress
type: feature
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-26T15:51:25Z
updated_at: 2026-12-26T15:51:25Z
---

Build design 68 (docs/design/68-one-hop-revocations.md), in the four steps of its section 9.

A relay strips every revocation from the adverts it passes on. Each node carries the records in its own adverts, and only while a direct neighbour's set hash (two unused header bytes, signed) differs from its own.

Replaces the per-link trimming of PR 585 and builds the repair design 48 proposed.

## Progress

Build order is 2, 3, 1, 4: stripping alone loses revocations on a busy LoRa link (design 68 §8).

- [x] Step 2: the signed hash (`libs/wayfinder/src/auth/set_hash.rs`).
- [x] Step 3: the sending rule and the neighbour table (`libs/wayfinder/src/auth/set_hash.rs`).
- [x] Step 1: relays strip `Revoke` records (`libs/batman/src/wire.rs`, `passes_a_relay`). Completes wf-233.
- [x] Step 4, first half: the fingerprint beside a record that would not fit (`libs/wayfinder/src/auth/ogm.rs`, `takes_fingerprint_turn`).
- [ ] Step 4, second half: the metrics (with `wf-5yr6`).
