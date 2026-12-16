---
# wf-51
title: 'security(wayfinder-auth): gap-4B — verify_cert accepts a reserved node_mac (broadcast, multicast, all-zeros)'
status: completed
type: bug
priority: high
tags:
    - 'area::auth'
    - 'effort::S'
    - 'type::security'
created_at: 2026-09-28T04:42:55Z
updated_at: 2026-09-28T04:42:57Z
---

> Imported from GitLab wf-49, opened 2026-08-31, closed 2026-08-31.

Child of wf-37 (consequence B). Split out per the analysis note on wf-37: B is **not blocked
on wf-18** and can land on its own — a few lines, no wire change, no design dependency.

## What

`verify_cert` (`libs/wayfinder-auth/src/cert.rs`) never inspects the MAC's bits, so a
misissuance can bind a member at a **reserved address**: broadcast, all-zeros, or any
multicast (group-bit) MAC. The victim caches a pairwise key against e.g.
`ff:ff:ff:ff:ff:ff` and lists it as an admitted member. Contained to admission — a bare
injector cannot answer a next-hop challenge — but a directed frame purporting to
originate from "every node" or from the null address would pass `verify_directed`.

## Fix

Reject a `node_mac` whose group/multicast bit is set (which subsumes broadcast) or that
is all-zeros, in `verify_cert`. `force_locally_administered_unicast`
(`libs/wayfinder-auth/src/mac.rs`) already encodes this convention on the *derive* side;
nothing checks it on the *verify* side.

Note wf-18 option 1 (derive the MAC from the key) would subsume this for free — it is
worth having regardless, as the check that holds whatever path wf-18 takes.

## Verified by

`attack_reserved_address_originator` in `sim/scenarios/red_team.py` (MR GitLab !150), currently
baselined GAP.

---

_Migrated from GitHub issue [#51](https://github.com/benj2468/wayfinder/issues/51), opened by benj2468._
