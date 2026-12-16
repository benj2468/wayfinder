---
# wf-236
title: 'docs(design): remove link-layer version 1 from design 27 if §10.2''s recommendation is accepted'
status: todo
type: task
created_at: 2026-12-06T17:59:17Z
updated_at: 2026-12-06T17:59:17Z
---

🤖 **security-engineer**: follow-up to design 27 §10.2 (#234), conditional on Ben accepting its recommendation to drop link-layer version 1.

§10.2 measures that the 8-byte ICV (version 1) rescues no frame on any carrier: the full-cert OGM is over BLE's 270 B cap at both versions, and the only frame version 1 would give margin to (a `CertReq` at exactly 270 B under version 0) does not need it. If Ben accepts dropping it, design 27 is revised as follows, and nothing else in the design depends on version 1:

- **§2.1:** remove the paragraph on assembling RFC 8439 from `chacha20` + `poly1305` for the 8-byte ICV; the suite is `chacha20poly1305` with its fixed 16-byte tag.
- **§4.2:** TCI version 0 is the only defined version; values 1–3 are reserved. Overhead is 27 B, with no "19 B at version 1". #221's version-1 cost paragraph (the 2^-34.8 table) is deleted.
- **§4.6 step 2:** `version != 0` → `BadTag`; no per-link version allowance.
- **§4.10:** no `icv_len` field (added by #221).
- **§4.12:** the `LinkIcvFailures` alarm (added by #221 as version 1's precondition) is removed.
- **§10 step 1:** drop "the 8-byte-ICV construction with RFC 8439 vectors"; **step 3** and **step 6** lose the version-1 config and alarm wiring.
- **§11:** "version 1 on a link not configured for it → `BadTag`" becomes "any version other than 0 → `BadTag`".
- **#221:** the 8-byte path (`wayfinder_auth::aead`'s truncated tag and its vectors) is removed before merge rather than kept unused. The role rules allow no cryptographic construction without an RFC behind it unless it is needed; an unused one is review and audit cost with no user.

---

_Migrated from GitHub issue [#236](https://github.com/benj2468/wayfinder/issues/236), opened by app/crew-benj2468._
