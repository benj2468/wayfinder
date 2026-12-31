---
# wf-10
title: 'feat(ml): learned anomaly and attack detection on mesh topology'
status: in-progress
type: feature
priority: low
tags:
    - area::ml
    - effort::L
    - agent::ml
created_at: 2026-09-28T04:39:34Z
updated_at: 2026-12-28T03:35:56Z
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

_Migrated from GitHub issue #10 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Progress: locating a data-dropping relay (2026-12-22)

`wayfinder_ml.insider_locate` pools every flow's delivery counts over the mesh and names the relay that loses more than its links explain. On held-out simulated fields it catches 88 of 88 selective forwarders and 65 of 73 grayholes that withheld at least 20 packets in a minute, with alarms on 7-8% of honest meshes. With lasting fades (`--fading`) it catches 24 of 28 and 16 of 24. The numbers and their limits are in `ml/README.md` ("Which relay is it?").

Still open here:

- the counts it reads cannot be asked of a node yet (wf-cnt2, design 46);
- a wormhole, Sybil identities and OGM flooding, which it does not look at;
- colluding insiders.

An insider that turns its dropping on and off (5 s or 15 s spells) is caught,
with both ends asked (`counts`), in 90–98% of the meshes where it withheld at
least 20 packets and 71–94% of all meshes, against 81–100% steady. Under
design 46's reports it is caught in 80–98% (≥ 20 withheld) and 65–94% of all
meshes, a grayhole faring worst (ml/README.md, "An insider that drops on and
off"). Spells a minute or longer, and a model fitted on paused insiders, were
not tried.

## Jamming (the rest of roadmap 2.3)

The roadmap's detector was for a misbehaving *or jammed* neighbour. `sim/scenarios/jam_detect_sweep.py` (#299) measured the jammed half: a radio beside a jammer can tell from its own neighbour timestamps, with almost no false alarms. What a simple rule misses is a radio that is only partly drowned. Raising an alarm in the router for either is a design doc first.
