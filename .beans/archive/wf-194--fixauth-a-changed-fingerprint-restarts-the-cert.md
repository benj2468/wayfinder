---
# wf-194
title: 'fix(auth): a changed fingerprint restarts the cert-request backoff, so an outsider buys one CertReq per forged OGM'
status: completed
type: bug
created_at: 2026-11-29T23:45:40Z
updated_at: 2026-12-03T06:45:12Z
---

🤖 **security-engineer**: found while measuring wf-148 in #193.

**What.** `OgmAuth::build_cert_request` (`libs/wayfinder/src/auth/distribution.rs`) dedups lazy-cert fetches per originator, but when an OGM names a fingerprint that differs from the in-flight request's, it treats that as a rotation and resets `attempts` to 0 and `next_attempt` to zero. A `CertFp` OGM is answered before any signature can be checked (the cert is what is missing), so an outsider holding no key can send unsigned OGMs for one made-up originator, each with a fresh random fingerprint, and every one costs the receiving member a `CertReq`. A `CertReq` carries the requester's own certificate and a signature, so it is larger than the frame that provoked it: airtime amplification above 1x.

**Measured** (`red_team.py::attack_outsider_from_range_buys_cert_requests`, two members on a contended LoRa link, outsider from range): members sent up to 826 frames in the flooded minute against 45 in a quiet one, and delivery between them fell to 7% at 1500 m, where the same outsider sending plain forged OGMs costs nothing (capture holds, 100% delivery). With one originator and a *fixed* fingerprint the cost is bounded (68 vs 45 frames: the retry budget runs out).

**Fix direction (mine to do, needs Ben's review as auth/wire).** A fingerprint change must not restart the retry budget for free: e.g. keep the backoff running across a fp change, or rate-limit `CertReq` emission per link-source / globally on a token bucket, so the members' cost per minute is bounded regardless of what the outsider sends. Test-first: the red-team case flips GAP → HELD.

---

_Migrated from GitHub issue [#194](https://github.com/benj2468/wayfinder/issues/194), opened by app/crew-benj2468._
