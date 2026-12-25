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
- The design's open question is answered for a pair 0.1 s apart: the neighbour
  kept its route through the refused adverts, before and after the fix. So the
  loss was the revocation, not the route.

## Summary of Changes

An advert now fits every link it goes out on, in two PRs.

- Part 1 (PR 584): a node builds its own adverts for each link (`poll_due_ogms`, `libs/wayfinder-driver-core/src/lib.rs`), and `RevocationList::attach_to_ogm` puts a revocation the link has not carried yet first.
- Part 2: a relayed advert that is too long for a link goes out there without the revocations it has no room for. `trim_revocations` (`libs/wayfinder/src/auth/trim.rs:18`) cuts them and `plan_deferred` (`libs/wayfinder-driver-core/src/lib.rs:1654`) plans each shorter copy. All three shells call it: `libs/wayfinder-driver/src/driver.rs:2738`, `libs/wayfinder-embedded-driver/src/lib.rs:1369` and `libs/wayfinder-tick-driver/src/lib.rs:616`. The relay floods the cut records in its own adverts.
- One change from the design: another kind of frame over a link's size is still handed to the link, whose refusal is what counts the failure and raises the alarm.
- Not fixed, as the design accepts: a node with full certificates and only BLE links has no room for any revocation, and `wayfinder-tap` warns about it at startup.
