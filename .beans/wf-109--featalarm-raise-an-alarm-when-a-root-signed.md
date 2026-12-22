---
# wf-109
title: 'feat(alarm): raise an alarm when a root-signed certificate carries a low-order x25519 key'
status: completed
type: feature
priority: low
tags:
    - area::auth
    - effort::S
created_at: 2026-10-18T23:41:05Z
updated_at: 2026-12-21T19:57:37Z
---

## Problem

Since wf-103's fix, a node refuses an OGM whose certificate carries a low-order X25519 key (`AuthError::NonContributoryKey`). It logs that refusal only at `trace!`.

That certificate is a **misissuance**: the mesh root genuinely signed it. That makes it a sibling of `MacKeyMismatch`, which raises `AlarmKind::IdentityConflict` from the OGM path on purpose, so a root-signed bad credential is "said out loud" rather than filed as a quiet drop (see the comment above `report_identity_conflict` in `libs/wayfinder/src/auth/ogm.rs`). An operator currently has no way to learn that their CA minted such a certificate, or that a node is being refused for holding one.

## Fix

- A new `AlarmKind` (e.g. `MisissuedCertificate`) raised from the OGM path when `pairwise_key` refuses a verified cert, with `Subject::Node(cert mac)`. The board coalesces on `(kind, subject)`, so a flood stays one row.
- Wire it end to end: the proto enum, `RouterAdapter`, the TUI and web formatting, as for `IdentityConflict`.
- The two lazy-distribution refusals (`CertReply`, `CertReq`) can stay at `trace!`, or raise the same kind.

Deferred from the wf-103 PR to keep that security fix to one reviewable change.

---

_Migrated from GitHub issue #109 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Summary of Changes

A new `AlarmKind::MisissuedCertificate` (code 15, `misissued_certificate`,
`Warning`, subject `Node(cert mac)`) is raised whenever a root-signed
certificate is refused for a low-order X25519 key, at all three doors: the
OGM path, `ingest_cert_reply` and `verify_cert_request`. The lazy doors raise
it too, since a lazy-distribution mesh would otherwise refuse the credential in
silence. Wired through the proto enum (`ALARM_KIND_MISISSUED_CERTIFICATE`),
`RouterAdapter`, the TUI and the web dashboard.
