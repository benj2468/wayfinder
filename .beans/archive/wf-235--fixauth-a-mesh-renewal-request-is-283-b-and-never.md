---
# wf-235
title: 'fix(auth): a mesh renewal request is 283 b and never crosses a ble link'
status: completed
type: bug
created_at: 2026-12-06T17:59:02Z
updated_at: 2026-12-11T00:54:34Z
---

🤖 **security-engineer**: found while answering review on #234 (design 27 §10.2's fragment counts).

**What.** A mesh renewal request (design 24) is **283 B on the air in plaintext**, and BLE refuses any frame over `MAX_REASSEMBLED_LEN` = 270 B (`libs/blue/src/frame.rs:103`). Measured on an authenticated pair by `renewal_frame_lengths_on_the_wire_are_pinned` (`wayfinder-test`, in #234): link header 14 + `RenewReq` header 9 + certificate 156 + nonce 16 + signature 64 + directed trailer 24 = 283 B. The `RenewReply` is 203 B and fits.

**Consequence (from the code, not yet reproduced over a `GenericBleLink`).** A board whose only route to its authority crosses a BLE hop can never renew over the mesh. Its `RenewReq` is refused by the link on every poll, `CertExpiring` stands until the certificate lapses, and the node then drops out of the mesh. Unlike wf-233 this does not need a revocation in flight; it is every renewal, in both full-cert and lazy distribution modes. Raising the cap is not open to legacy advertising (15 × 18 B = 270 B).

**Fix direction (auth lane, mine).** The request does not need to carry the certificate: the authority keeps the holder record it renews against (`CertAuthority::renew_holder`), so the requester can name its certificate by fingerprint, as lazy distribution's `CertFp` does. That takes the frame to about 159 B. It is a wire change to `RenewReq` (a new body version), so it goes through a short design 24 revision first.

**Test that should go red first:** a `RenewReq` built by `OgmAuth::poll_renewal` fits `MAX_REASSEMBLED_LEN`, and a renewal over a `GenericBleLink` pair completes.

---

_Migrated from GitHub issue [#235](https://github.com/benj2468/wayfinder/issues/235), opened by app/crew-benj2468._
