---
# wf-63
title: 'feat(embedded): let a board renew its own certificate over the mesh'
status: completed
type: feature
priority: normal
tags:
    - 'area::auth'
    - 'area::embedded'
    - 'effort::L'
    - needs-design
created_at: 2026-09-28T04:44:16Z
updated_at: 2026-09-28T04:44:20Z
---

> Imported from GitLab wf-61, opened 2026-09-12, closed 2026-09-26.

Design doc: `docs/design/24-embedded-certificate-renewal.md`.

The last thing left from wf-52. Designs 20/21/22 and wf-55 got a board onto an authenticated mesh; it cannot **stay** there.

## The problem

`nix/machines/wayfinder-ca/common.nix:283` sets `cert_ttl_secs` to 7 days, deliberately — a certificate's lifetime is the only revocation bound that reaches a member which is offline when the revocation floods. A host node renews itself (`libs/wayfinder-driver/src/renew.rs`). A board cannot, and the code says so: `libs/wayfinder-embedded-driver/src/settings.rs:99` refuses to persist a renewal provider at all (test `a_renewal_provider_is_not_persisted`), because renewal means opening a *client* connection and a board has no IP stack.

So `csr install --renew-from` against a board is silently useless, and **every embedded node needs a three-step operator ritual every week, per board** — `csr request` over serial, `csr submit` at the CA (which parks for approval), `csr install` back over serial.

## The insight

"No IP stack" is true and beside the point. A board due for renewal is by definition still holding a valid certificate, so it is a *routing member* — and the authority is a mesh node too (`nix/machines/wayfinder-ca` joins its own tunnel and carries a `UdpMulti` link precisely so it routes as well as signs). The board already has a path to the authority; it just has no way to speak over it.

And the exchange exists under another name. `CertReq`/`CertReply` (0x05/0x06) already do routed-unicast request/reply with TTL relay between two nodes with no sockets. Better still, `verify_cert_request` (`libs/wayfinder/src/auth.rs:2139`) takes a body of `cert || signature` and verifies it against the anchor with a revocation check and proof-of-possession — which is **exactly** what the authority's renewal rule needs, since re-issue is a holder match (same address, same key, while `now_unix <= not_after`). **There is no new credential format to design.**

## Shape

`RenewReq = 0x0c` / `RenewReply = 0x0d`, relay arms copied from `handle_cert_req`, body copied from `verify_cert_request`. The board persists a provider whose target is a `Mac` rather than a socket address, still pinned by trust anchor.

The one genuinely new piece: **design 13 put the authority off the router loop**, so the CA cannot answer a `RenewReq` the way it answers a `CertReq`. The router verifies what is decidable from `no_std` auth state and hands a decision-free fact to the driver; the authority task re-issues; the reply goes back asynchronously. That asymmetry is why this cannot just extend the cert-reply path. §4.3.

## The wrinkle worth knowing about

`due_renewal = !expired && now >= renew_from`. A board holds `Clocked::AtLeast(floor)`, which **can** prove an instant is past and **can never** prove one is still ahead. So a board can prove it is *due* and cannot prove it is *not yet expired*. It therefore attempts renewal whenever it can prove `renew_from` is past and lets the authority judge expiry — design 20 §5.1's "enforcement is distributed", applied once more. §4.5, and it is the test most likely to be got wrong.

## Explicit non-goals

Enrollment over the mesh (a credential-less board cannot route authenticated, so first enrollment stays the serial act wf-59 resolved), and renewal for a **lapsed** board — that stays locked out on purpose, since letting an expired credential bootstrap a fresh one turns the revocation bound into a formality for exactly the case it exists for.

## Stopgap available today, zero code

Per-approval cert TTL already ships (`122e448`) and `MAX_CERT_TTL_SECS` is 10 years, so an operator can approve a board for a year right now. Rejected as *the* answer — it trades the revocation bound away on the members most likely to end up in someone's pocket — but it stops the weekly drop-off while this is built.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-26.

Shipped in c9237fa (`feat(auth): renew a board's membership certificate over the mesh`, merged via 95d8f89); design 24 moved to `docs/design/implemented/`. Closing.

---

_Migrated from GitHub issue [#63](https://github.com/benj2468/wayfinder/issues/63), opened by benj2468._
