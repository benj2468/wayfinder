---
# wf-dg0w
title: 'fix(auth): replaying an old advert brings back a renewed member''s old certificate'
status: completed
type: bug
priority: normal
tags:
    - area::auth
    - type::security
created_at: 2026-12-27T22:09:00Z
updated_at: 2026-12-27T22:09:00Z
---

🤖 **security-engineer**: found by reading `cache_neighbor` (`libs/wayfinder/src/auth/pairwise.rs`), shown by tests.

A renewed member's old certificate stays valid for about a quarter of its life. `verify_ogm` caches the certificate of any OGM that verifies, before anything looks at the OGM's number. So a radio with no key can record a member's OGM, wait for the member to renew, and send the recording again: the old certificate replaces the new one at every node that hears it.

Each of the member's own OGMs that names the new certificate by fingerprint is then dropped. One replay per OGM is enough, until the old certificate expires. That hits:

- a revocation over BLE, with default settings: it only fits beside a fingerprint (design 68 §3.4), so the revoked radio itself can keep its neighbours from hearing of it;
- every OGM but the beacons with `lazy_cert_distribution` on, which costs the route.

A recorded `CertReply` does the same to a fetch in flight.

## Summary of Changes

- `cache_neighbor` refuses a certificate issued before the one it holds, unless that one has not come in for ten minutes. All three ways into the cache go through it: `verify_ogm` (`auth/ogm.rs`), `ingest_cert_reply` and `verify_cert_request` (`auth/distribution.rs`), on every node.
- The ten minutes are for a node that restarts without its renewed certificate and goes back to the one before.
- Design 01 §8 claimed that the OGM's number stopped this. Corrected.
