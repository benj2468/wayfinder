---
# wf-29
title: 'bug(wayfinder-web) revoking a VPN node appears to do nothing'
status: completed
type: task
created_at: 2026-09-28T04:41:03Z
updated_at: 2026-09-28T04:41:07Z
---

> Imported from GitLab wf-27, opened 2026-08-28, closed 2026-08-28.

```
revoked a VPN registration mac=32:ed:2e:13:5d:f9
```
node appears active still in the headplane dashboard as well as in our own dashboard

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-28.

## Root cause analysis (for whoever picks this up)

Confirmed a real bug, and a *silent* one — the RPC returns success, which is why the log
line looked fine.

`HeadscaleCoordinator::revoke` (`libs/wayfinder-server/src/vpn.rs:439`) deletes only the
per-MAC Headscale **user**, on the reasoning in its own comment that this *"takes its
registrations and its outstanding preauth keys with it."*

That contradicts what the same file already knows about tagged nodes. `enroll` tags every
key it mints (`vpn.rs:390`, `"aclTags": [self.node_tag]`), and the comment in `peers()`
(`vpn.rs:411-419`) spells out the consequence: *"Headscale reassigns a tagged node to the
synthetic `tagged-devices` user — so `user` is never the MAC on a node this system
registered."* The registered node is therefore not among the MAC user's nodes, so deleting
that user reaps only unspent preauth keys. Headscale answers success, `revoke` returns
`Ok(())`, `libs/wayfinder-server/src/transport.rs:1288` logs `revoked a VPN registration`,
and the node keeps its tunnel.

Nothing in `vpn.rs` ever calls `DELETE /api/v1/node/{id}`. The only node endpoint used is
the `GET /api/v1/node` at `vpn.rs:326`.

## Why the live test does not catch it

`libs/wayfinder-server/tests/headscale_live.rs:75` says it outright: *"No node has
registered, so this MAC is absent."* `mints_revokes_and_is_idempotent` exercises
mint/list/revoke against a user that never owned a node, so the one case that fails —
deleting an actually-registered *tagged* node — is never reached.

## Suggested fix

In `revoke`:

1. `list_nodes()` and select the nodes belonging to this MAC using the same three-way
   correlation `peers()` already implements (`vpn.rs:420-431`): the preauth key's user
   first, then the node's own `user`, then the hostname.
2. `DELETE /api/v1/node/{id}` for each match.
3. *Then* delete the user, as today, to reap unspent preauth keys.

Constraints to preserve:

- **Idempotence is contractual**, not incidental — `revoke_vpn_alongside_mesh`
  (`transport.rs:1312`) retries through this path after a half-completed mesh revoke, and
  `half_completed_revoke_message` (`transport.rs:1344`) tells the operator to re-run
  `wayfinderctl vpn revoke`. A MAC with no user and no nodes must stay success. Treat
  `404` on the node delete as success, the way the user delete already does
  (`vpn.rs:461`).
- **Ordering matters**: delete nodes before the user. The reverse re-opens the race the
  current comment is guarding against — a revocation racing an enrollment leaving a usable
  credential behind.
- Do not widen the match. The `hostname` fallback is a display name an operator can edit;
  the comment at `vpn.rs:110` warns that revoking one peer must never revoke another's
  tunnel. Keep the fallback last and exact-match only.

**Test-first** (repo convention, see `CLAUDE.md` / the `tdd` skill). Two levels:

- A mocked-HTTP unit test in `vpn.rs`'s test module (there is already one there feeding a
  captured tagged-node response — `a_tagged_peer_is_correlated_through_the_key_it_registered_with`,
  `vpn.rs:865` — which is the right shape to copy): revoking a MAC whose node is owned by
  `tagged-devices` must issue the node delete.
- Extend `headscale_live.rs::mints_revokes_and_is_idempotent` to actually register a node
  against the minted key before revoking, so the gap that hid this closes for good.

## Relationship to wf-30

The stale signal-quality row in wf-30 is downstream of this: the revoked node stayed on the
tunnel, kept transmitting, and kept re-creating its link-quality row. Fixing this ticket
makes wf-30's symptom disappear for VPN-linked nodes, but wf-30 still needs its own fix for a
revoked node on a shared radio segment, which has no tunnel to be removed from.

---

_Migrated from GitHub issue [#29](https://github.com/benj2468/wayfinder/issues/29), opened by benj2468._
