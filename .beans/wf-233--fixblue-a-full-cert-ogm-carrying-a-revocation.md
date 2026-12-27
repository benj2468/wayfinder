---
# wf-233
title: 'fix(blue): a full-cert ogm carrying a revocation exceeds ble''s 270 b cap and is never sent'
status: completed
type: bug
created_at: 2026-12-06T17:53:07Z
updated_at: 2026-12-25T22:00:00Z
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
- Left: an advert this node relays. PR 585 trimmed its records for each link and was closed (Ben, 2026-12-26). Design 68 (wf-g5ub) strips every record from a relayed advert instead. Its step 1 finishes this bean.

## Summary of Changes

Design 68 fixes this. A relay drops every `Revoke` record from an OGM it passes on (`passes_a_relay`, `libs/batman/src/wire.rs`), so a full-certificate OGM no longer grows past BLE's 270 B on its way. Each node sends the records only in its own OGMs, on a link where a neighbour lacks one (`libs/wayfinder/src/auth/set_hash.rs`), and only where they fit (design 45 Part 1).

`a_reflooded_ogm_carries_no_revocation` (`libs/wayfinder/src/reflood_tests.rs`) checks both ways a relay sends, and that the result fits BLE. `a_revocation_crosses_a_line_in_each_nodes_own_ogms` (`libs/wayfinder-test/src/integration_tests.rs`) checks that the revocation still reaches the end of a line.

Left for step 4 of wf-g5ub: beside a node's **own** full certificate there is no room for a record on BLE, so the record does not cross a BLE link while the certificates are full ones.
