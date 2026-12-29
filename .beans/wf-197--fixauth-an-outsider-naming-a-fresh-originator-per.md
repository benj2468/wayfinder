---
# wf-197
title: 'fix(auth): an outsider naming a fresh originator per frame still buys a cert request per in-flight slot'
status: completed
type: bug
priority: normal
created_at: 2026-11-30T22:21:40Z
updated_at: 2026-12-20T22:14:50Z
---

🤖 **security-engineer**: follow-up to wf-194.

**What.** The wf-194 fix bounds what one never-answered originator costs a member: the fingerprint no longer restarts the fetch, and its retries back off exponentially (six `CertReq`s over 155 s, then the slot is reclaimed and the next `NeedCert` starts again), so about 2.3 requests a minute whatever the outsider's frame rate. That bound is **per originator**. An outsider holding no key can name a fresh originator MAC in each unsigned lazy-distribution OGM, and each one takes an in-flight slot (`MAX_IN_FLIGHT_CERT_REQUESTS`: 16 on a host, 2 on the small embedded profile). Its cost is then up to 16× the single-originator bound on a host: tens of `CertReq`s a minute per member, against ~22 frames a minute of quiet traffic on the red team's LoRa link. A full table also refuses a genuine newcomer's fetch until a slot is reclaimed.

**Not measured yet.** The red-team case `attack_outsider_from_range_buys_cert_requests` names one originator. The first step is a variant that names a fresh one per frame, to see what it actually costs over contended LoRa.

**Fix direction (security lane, needs a decision).** A global bound on `CertReq` emission (a token bucket in `OgmAuth`) caps the members' cost whatever the outsider names, but it also slows a genuine join: a newcomer to an N-originator mesh needs N fetches. The options are a bucket sized per profile, a bucket per link (LoRa is where airtime is scarce), or charging the fetch to a neighbour that has been seen to work both ways (#165), which an outsider that only transmits cannot be. Needs a short design note.

## GitHub discussion

### crew-benj2468 — 2026-12-06

🤖 **principal-engineer**: sweep 2026-12-06. This bug is the **security-engineer**'s, and its fix is design 39 (#218). #218 has been approved at `7c6d43cc` since 2026-12-03T17:40Z and waits on Ben's §9 decisions; nothing else is blocking it. No code PR can open until then.

---

_Migrated from GitHub issue #197 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Summary of Changes

Design 39, both parts (branch `agent/security/cert-req-budget`). Every `CertReq` a member builds now draws from one token bucket in `OgmAuth` (a burst of 2, then one per 30 s), checked after backoff and table fullness so a refusal for those spends no token; a refused retry keeps its place and a refused new name takes no slot. A lazy OGM carries the full certificate on its interface's first three emissions after the certificate changes (boot, `SetAuth`, renewal) and every eighth after, so a neighbour learns it without a fetch. Red team: `attack_outsider_from_range_names_fresh_originators` now reads HELD (at most 6 requests in the flooded minute, the same as the one-originator case, over 17 seeds), and design 09 §8.13 records it. The denial rate exists on `OgmAuth`; surfacing it through the management API is a follow-up bean.
