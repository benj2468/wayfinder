---
# wf-32
title: 'security(dataplane): group-link-dst bypasses the pairwise-tag check on directed frames'
status: completed
type: bug
priority: critical
tags:
    - 'area::routing'
    - 'effort::M'
    - 'type::security'
created_at: 2026-09-28T04:41:21Z
updated_at: 2026-09-28T04:41:23Z
---

> Imported from GitLab wf-30, opened 2026-08-28, closed 2026-08-29.

Found by the 2026-08 red-team sweep. Severity: **high**. Attacker needs no credential.

## Mechanism
`strip_directed` (`libs/wayfinder-driver-core/src/lib.rs:161`) decides whether to *require and verify* the pairwise trailer from the **link-layer** destination — it returns the frame unverified when `frame.dst.is_multicast()`. But `handle_unicast`/`handle_mcast` (`libs/batman/src/engine.rs:1302`, `:1361`) decide `DeliverLocal` from the **inner** BATMAN header `dest`, and the demux keys only on `payload[0]`. Nothing ties the two fields together.

So a `Unicast`/`Mcast` packet whose **link dst is a group MAC** (broadcast or an `01:00:5e:..` multicast MAC) but whose **inner dest is a member** skips the tag check entirely, then is delivered/relayed as a directed frame. `auth.rs`s own scope note asserts the opposite invariant.

## Impact
- **Direct injection into a member host**: an outsider hands forged L3 traffic (spoofed IP packets, forged responses) to a member`s TAP as if authenticated.
- **Relay laundering** (worse): aim the inner dest at a third member reachable only via a relay; the relay skips the tag on ingress, then `plan_dispatch` re-stamps its own *genuine* pairwise tag on the forward. An attacker who never shared a medium with the target gets data accepted as authenticated member traffic.

## Suggested fix
Gate the tag requirement on the BATMAN **packet type** (`Unicast`/`Mcast` always require a valid trailer), not on `frame.dst.is_multicast()`; or reject a `Unicast`/`Mcast` sub-type arriving under a multicast link dst before it reaches the engine.

## Verified by
`attack_multicast_addressed_directed_delivery` and `attack_injected_directed_laundered_by_relay` in `sim/scenarios/red_team.py` (MR GitLab !150), currently baselined GAP. Fixing this flips both to HELD.

---

_Migrated from GitHub issue [#32](https://github.com/benj2468/wayfinder/issues/32), opened by benj2468._
