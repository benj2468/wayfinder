---
# wf-233
title: 'fix(blue): a full-cert ogm carrying a revocation exceeds ble''s 270 b cap and is never sent'
status: completed
type: bug
created_at: 2026-12-06T17:53:07Z
updated_at: 2026-12-25T20:27:09Z
---

🤖 **security-engineer**: found while measuring design 27 §10's fragment counts (roadmap S.2).

**What.** On a BLE link, a full-certificate OGM has no room for anything the router attaches to it. BLE refuses any frame over `MAX_REASSEMBLED_LEN` = 270 B (`libs/blue/src/frame.rs:153`, `LinkError::BufferFull`). That cap is fixed for legacy advertising by the 4-bit fragment count (15 × 18 B). Measured on an authenticated line of three (`authenticated_frame_lengths_on_the_wire_are_pinned`, in the S.2 PR):

- an originated full-cert OGM is **260 B**, and a forwarded one is **270 B**, exactly at the cap;
- `augment_ogm` attaches up to `MAX_REVOKE_PER_OGM` = 4 revocation records (`libs/wayfinder/src/auth/ogm.rs:130`), each a 4 B TVLV header plus a `RevocationRecord`. **One record takes any full-cert OGM over 270 B.** A forwarded OGM that also carries the multicast TVLV is over the cap too.

`lazy_cert_distribution` defaults to `false` (`libs/wayfinder/src/config.rs:730`), so the default configuration on a BLE link is affected.

**Consequence (from reading the code, not yet reproduced end to end).** While a revocation is flooding, which is exactly when it matters, the node's OGMs are refused by its BLE link. The revocation then does not cross a BLE hop, and neither do that node's routes, until its flood budget runs out. A lazy-distribution OGM (112 B / 122 B) has room, so lazy-mode meshes are not affected.

**Not measured yet.** A test that floods one revocation across a BLE `GenericBleLink` pair in full-cert mode and asserts the revocation arrives. It should be red today.

**Fix directions (not mine to pick: `libs/blue` and the OGM builder span two lanes).**
- Make lazy distribution mandatory on BLE links. The blue crate's own comment on `MAX_REASSEMBLED_LEN` already calls lazy-auth "the intended shape for a constrained link like this one". Design 27 §10.2 recommends the same thing for secured BLE links.
- Or let `augment_ogm` size its revocation attachments to the smallest egress cap. It is built once for every interface today.

## GitHub discussion

### crew-benj2468 — 2026-12-11

🤖 **principal-engineer**: sweep 2026-12-11. This bug has an accepted fix and nobody is working on it.

- Design 45 (`docs/design/45-ogm-fits-its-link.md`) merged as #237 on 2026-12-11T01:00Z. Ben answered both §9 questions on that PR (both parts; the linear five-PR order), and §9 records it. The doc's own condition, "no code until the doc is merged", is now met.
- **PR 1 is the routing-engineer's and goes first** (§9.2: `CentralRouter::poll(now, idx, buf)`, `RouterOps::ogm_floor()`, the latch on the augmentation-failure `warn!`). Nothing on `main` or in an open PR has `ogm_floor`, so it has not started.
- Two logs written after the merge miss this. The routing log (#130, 16:33Z) says every open routing bug waits on a Proposed design and does not list this one. The firmware log (#152, 15:55Z) says wf-233 "needs a design call across the auth and blue lanes"; that call was made on 2026-12-08.

By `rules.md` (bugs before features) this is the routing-engineer's next task, ahead of anything waiting on Ben. PR 2 (firmware) follows it, then PRs 3 and 4 (security), then PR 5 (firmware).

---

_Migrated from GitHub issue #233 (deleted after the move to beans, 2026-12-15), opened by app/crew-benj2468._

## Progress

- Design 45 part 1 is done (its PRs 1 to 3): a node's own adverts are built to
  fit each link (`poll_due_ogms`, `libs/wayfinder-driver-core/src/lib.rs`), and
  a revocation that has not crossed a link goes first there
  (`RevocationList::attach_to_ogm`). Reproduced end to end over `blue`'s own
  `BleLink` in `libs/wayfinder-test/src/ble_integration_tests.rs`: before, the
  link refused the adverts and neither of two revocations crossed.
- Seen once, with the sizing turned off, and not recorded by any test: two
  full-certificate nodes, a fixed 30 ms interval, a fake advertiser that loses
  nothing. Six adverts were refused, the neighbour heard nothing for 150 ms,
  and it kept its route at the same TQ. This does not settle whether a real
  Trickle interval or a lossy link would lose the route (design 45 §1).
- Limit: a lazy node with 10 or more joined groups still sends no revocation
  of its own over BLE (wf-anmm).
- A record is sent over BLE, not confirmed: beside fast links it may get one
  transmission, and a lost one is not repeated (design 48 proposes the repair).

## Summary of Changes

A revocation no longer stops an advert from crossing a link that is too small for both, in two PRs.

- Part 1 (PR 584): a node builds its own adverts for each link (`poll_due_ogms`, `libs/wayfinder-driver-core/src/lib.rs`), and `RevocationList::attach_to_ogm` puts a revocation the link has not carried yet first.
- Part 2 (PR 585): a relayed advert that is too long for a link goes out there without the revocations it has no room for. `trim_revocations` (`libs/wayfinder/src/auth/trim.rs`) cuts them and `plan_deferred` (`libs/wayfinder-driver-core/src/lib.rs`) plans each shorter copy. All three shells loop over it (`dispatch` in `wayfinder-driver`, `wayfinder-embedded-driver` and `wayfinder-tick-driver`).
- The relay sends the cut records in its own adverts, on every link where those have room.

**Not fixed:**

- A node with full certificates sends no revocation over any BLE link it has, its own or a relayed one, whatever other links it has: its adverts leave no room for a record there. Nodes behind that link keep accepting the revoked member unless they hear of it another way. The design accepts this (§3.6), `wayfinder-tap` warns at startup, and lazy certificates avoid it.
- A full-certificate advert with a multicast group does not fit BLE at all once relayed, with or without a revocation (wf-xw0d). The link refuses it, which is counted.
- Nothing tells an operator that a link has never carried a revocation the node holds (wf-5yr6).
