---
# wf-l5cy
title: 'feat(linksec): sender keys, their exchange and the frame format'
status: completed
type: feature
priority: high
tags:
    - effort::L
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T15:03:26Z
parent: wf-w1rg
---

🤖 Design 27 §4.2 to §4.7 as changed by design 70 §3.3. The new `no_std` crate `libs/wayfinder-linksec`: seal and open a frame, the replay window, and the one-hop key exchange. No pre-shared keys. A certified neighbour's key is requested on the first unknown frame, within the budget in §3.3.

Done when design 27 §11's tests for the crate pass, as design 70 §3.3 changes them, the real exchange sizes are pinned by a test and fit BLE's 270 bytes, and both parsers have fuzz targets.

## Summary of Changes

- New crate `libs/wayfinder-linksec` (`no_std`, heap-free, sans-I/O): frame
  format, replay window, `KeyReq` / `KeyResp` / `NeedCert`, the per-interface
  budget of design 70 §3.3, rekey on a new revocation. Fuzz targets
  `data_frame` and `control_message`.
- Sizes with the 14 B link header, pinned by test: `KeyReq` 46 or 194, `KeyResp`
  114, 262 or 278, `NeedCert` 33. With a 270 B cap the answer carrying `want` is
  split, so nothing exceeds 270.
- Design 27 §11: the integrity-only and PSK tests are dropped with those
  features (design 70 §3.3). The `LinkSec` and driver-core group is wf-b7rd's.

API for wf-b7rd: `LinkSec<E: Entropy, PEERS, SAS>` with `enable`, `seal`,
`receive` (data and key messages, one entry point), `accept_plain`, `forget`,
`on_revocation`. The router implements `Membership`.

- `Membership::neighbor` must return **one-hop** neighbours only: the budget
  grows with each one.
- Call `on_revocation` only for a record not already held, and `forget` when a
  neighbour's adverts time out.
- `Refusal::Clone`, `TableFull` and `NotValid` are for the router to alarm on.
  `LinkSecCounterJump` has no detector yet.
- No `Entropy` implementation ships: the shells supply one.

Differences from design 27:

- A duplicate `KeyReq` or `KeyResp` is ignored. Nothing is cached or resent: a
  recorded message must cost no airtime.
- A certificate from a MAC that is not a neighbour (a rebooted node has none
  yet) is answered at most once per refill period and interface. It gets no peer
  slot, no budget, no request of ours and no place in the certificate cache.
- The `want` nonce is an ordinary pending request, not a PRF.
- The budget replaces the per-fingerprint backoff (design 70 §3.3).
- A `NeedCert` retry spends no budget, once for each request.
- Every interface re-keys on any new revocation, not only a neighbour's.

Not checked: nothing on hardware, and stack use of the cipher calls (§5.10),
which only a board image can show.
