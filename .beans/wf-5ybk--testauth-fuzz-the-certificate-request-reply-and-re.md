---
# wf-5ybk
title: 'test(auth): fuzz the certificate request, reply and renewal parsers'
status: todo
type: task
priority: normal
tags:
    - agent::security
created_at: 2026-12-30T04:50:06Z
updated_at: 2026-12-31T13:53:59Z
---

Found while adding the `fit_relayed_ogm` target (wf-fz0g). These take bytes from the air and have unit tests but no fuzz target:

- `OgmAuth::verify_cert_request` and `ingest_cert_reply` (`libs/wayfinder/src/auth/distribution.rs`)
- `OgmAuth::verify_renewal_request`, `ingest_renew_reply` and `handle_renew_req` (`libs/wayfinder/src/auth/renewal.rs`)

No bug is known in them. Add targets to `libs/wayfinder/fuzz`: no panic, and nothing but a genuine message is accepted. `proof_response.rs` there shows how to patch a genuine one.
