---
# wf-10
title: 'feat(ml): learned anomaly and attack detection on mesh topology'
status: todo
type: feature
priority: low
tags:
    - 'area::ml'
    - 'effort::L'
created_at: 2026-09-28T04:39:34Z
updated_at: 2026-10-18T23:21:14Z
---

> Imported from GitLab wf-8, opened 2026-08-06.

## Why

Third model target for the "smart" wayfinder, deferred behind next-hop
selection (see the `ml/` pipeline). Filed so the framing is not lost.

Unlike the other two targets this one is **additive**: it observes and reports
rather than steering routing, so a false positive costs an operator alert, not
a broken route. That makes it the lowest-risk of the three to deploy, even
though its data story is the hardest.

## What it would detect

Behaviour that is well-formed at the protocol level but wrong in aggregate:

- **Wormholes / OGM replay** — an originator appearing at implausible TQ from
  a neighbor whose own link quality cannot support it.
- **Sybil / identity churn** — originator-table pressure from identities that
  never carry traffic.
- **Blackholes** — a node advertising strong TQ that forwards nothing.
- **OGM flooding** — Trickle-inconsistent emission rates from a peer.

## Why the data story is harder

The other two targets get labels for free: the simulator's ground truth
*already* contains the answer. Here there are no attacks in the simulator to
label, so this needs an adversarial node model in `sim/engine` first — a
`Node` whose driver is replaced by a hostile frame generator. That is the bulk
of the work, and it is worth scoping separately.

Note this is a *detection* aid, not an authenticity mechanism: membership
certs (`wayfinder-auth`) remain what actually keeps non-members out. This
targets the in-mesh misbehaving-member case that crypto cannot address.

## Prerequisites

- Router-state introspection through `PyDriver` (wf-8).
- An adversarial node model in `sim/engine`.
- Should reuse `wayfinder-auth` state (`security_status`) as features — a node
  failing verification is a strong prior.

## GitHub discussion

### benj2468 — 2026-10-18

Blocker update, 2026-10-18: wf-8 (projecting router state into Python for feature extraction) is closed, so the PyDriver introspection this was waiting on exists. For wf-10, an adversarial node model also exists now (`sim/src/wayfinder_sim/adversary.py`, `sim/scenarios/red_team.py`), which can supply labelled attack traffic. Still long-horizon research; priority unchanged.

---

_Migrated from GitHub issue [#10](https://github.com/benj2468/wayfinder/issues/10), opened by benj2468._
