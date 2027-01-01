---
# wf-5ybk
title: 'test(auth): fuzz the certificate request, reply and renewal parsers'
status: completed
type: task
priority: normal
tags:
    - agent::security
created_at: 2026-12-30T04:50:06Z
updated_at: 2027-01-01T20:41:39Z
---

Found while adding the `fit_relayed_ogm` target (wf-fz0g). These take bytes from the air and have unit tests but no fuzz target:

- `OgmAuth::verify_cert_request` and `ingest_cert_reply` (`libs/wayfinder/src/auth/distribution.rs`)
- `OgmAuth::verify_renewal_request`, `ingest_renew_reply` and `handle_renew_req` (`libs/wayfinder/src/auth/renewal.rs`)

No bug is known in them. Add targets to `libs/wayfinder/fuzz`: no panic, and nothing but a genuine message is accepted. `proof_response.rs` there shows how to patch a genuine one.

## Summary of Changes

Two targets in `libs/wayfinder/fuzz`, each over raw bytes and over a patched genuine message, asserting that nothing but the genuine message is accepted:

- `cert_exchange`: `OgmAuth::verify_cert_request` and `OgmAuth::ingest_cert_reply`.
- `renewal`: `OgmAuth::verify_renewal_request`, `OgmAuth::handle_renew_req` (with `take_renewal_request`) and `OgmAuth::ingest_renew_reply` (with `take_renewed_cert`).

Three minutes of each found nothing (about 53,000 and 43,000 runs).
