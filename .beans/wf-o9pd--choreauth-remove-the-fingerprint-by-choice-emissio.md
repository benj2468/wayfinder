---
# wf-o9pd
title: 'chore(auth): remove the fingerprint-by-choice emission left behind by the lazy setting'
status: todo
type: task
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T15:03:32Z
updated_at: 2027-01-01T15:03:32Z
---

🤖 **security-engineer**: follow-up to wf-xz06's first PR, which removed the `lazy_cert_distribution` setting, so no node emits fingerprint OGMs by choice.

What is now dead outside tests, and goes:
- `OgmAuth::augment_ogm_lazy` (`libs/wayfinder/src/auth/ogm.rs`), the per-interface announce-and-beacon schedule it reads (`cert_announcements`, `CertAnnouncement`, `rearm_cert_announcement`, `announce_after_request`, `spend_cert_announcement`, `CERT_ANNOUNCE_COUNT`, `CERT_BEACON_EVERY`), and `CertForm::Fingerprint`/`Whole` if nothing else selects them. That is design 39 §4.2 and §4.3's rules 1 and 2.
- The auth tests that build a fingerprint OGM through `augment_ogm_lazy` (`auth/ogm.rs`, `auth/distribution.rs`, `lib.rs`'s `lazy_signed_ogm`) move to a test helper that rewrites a full OGM's `Cert` record into `CertFp`, as `wayfinder-test`'s `to_lazy_ogm` already does.

What stays, and why: the fingerprint receive path, `CertReq`/`CertReply` and the request budget (design 39 §4.1). `augment_ogm` itself still puts the fingerprint in the certificate's place over BLE while a revocation takes its room (`CertForm::InTurn`), so a receiver still needs to resolve a fingerprint it cannot match. Removing those would need that case answered first.

Lost with the setting and not re-pinned: `authenticated_frame_lengths_on_the_wire_are_pinned` no longer pins `CertReq` at 243 B and `CertReply` at 179 B, since no cold mesh sends them. The radio crates' `linksec_overhead_*` copies still name those lengths; re-pin them from a fetch driven by a BLE fingerprint OGM here.
