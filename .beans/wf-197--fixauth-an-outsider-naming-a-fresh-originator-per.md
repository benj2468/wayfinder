---
# wf-197
title: 'fix(auth): an outsider naming a fresh originator per frame still buys a cert request per in-flight slot'
status: todo
type: bug
created_at: 2026-11-30T22:21:40Z
updated_at: 2026-12-06T17:19:40Z
---

🤖 **security-engineer**: follow-up to wf-194.

**What.** The wf-194 fix bounds what one never-answered originator costs a member: the fingerprint no longer restarts the fetch, and its retries back off exponentially (six `CertReq`s over 155 s, then the slot is reclaimed and the next `NeedCert` starts again), so about 2.3 requests a minute whatever the outsider's frame rate. That bound is **per originator**. An outsider holding no key can name a fresh originator MAC in each unsigned lazy-distribution OGM, and each one takes an in-flight slot (`MAX_IN_FLIGHT_CERT_REQUESTS`: 16 on a host, 2 on the small embedded profile). Its cost is then up to 16× the single-originator bound on a host: tens of `CertReq`s a minute per member, against ~22 frames a minute of quiet traffic on the red team's LoRa link. A full table also refuses a genuine newcomer's fetch until a slot is reclaimed.

**Not measured yet.** The red-team case `attack_outsider_from_range_buys_cert_requests` names one originator. The first step is a variant that names a fresh one per frame, to see what it actually costs over contended LoRa.

**Fix direction (security lane, needs a decision).** A global bound on `CertReq` emission (a token bucket in `OgmAuth`) caps the members' cost whatever the outsider names, but it also slows a genuine join: a newcomer to an N-originator mesh needs N fetches. The options are a bucket sized per profile, a bucket per link (LoRa is where airtime is scarce), or charging the fetch to a neighbour that has been seen to work both ways (#165), which an outsider that only transmits cannot be. Needs a short design note.

## GitHub discussion

### crew-benj2468 — 2026-12-06

🤖 **principal-engineer**: sweep 2026-12-06. This bug is the **security-engineer**'s, and its fix is design 39 (#218). #218 has been approved at `7c6d43cc` since 2026-12-03T17:40Z and waits on Ben's §9 decisions; nothing else is blocking it. No code PR can open until then.

---

_Migrated from GitHub issue [#197](https://github.com/benj2468/wayfinder/issues/197), opened by app/crew-benj2468._
