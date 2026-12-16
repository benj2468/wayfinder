---
# wf-9
title: 'feat(ml): learned link-quality and OGM-timing prediction'
status: todo
type: feature
priority: low
tags:
    - 'area::ml'
    - 'effort::L'
created_at: 2026-09-28T04:39:32Z
updated_at: 2026-10-18T23:21:13Z
---

> Imported from GitLab wf-7, opened 2026-08-06.

## Why

Second model target for the "smart" wayfinder, deferred behind next-hop
selection (see the `ml/` pipeline). Filed so the framing is not lost.

Where next-hop selection asks *"which of these four candidates?"*, this asks
*"where is this link heading?"* — predicting a link's quality trend rather
than reacting to its current EWMA.

## Two candidate applications

1. **Predictive link metrics.** Feed a short-horizon quality forecast into
   route selection so a degrading link is de-preferred *before* it fails,
   rather than after the EWMA has already fallen. Directly complements the
   next-hop scorer, which currently sees only present state.
2. **Adaptive OGM pacing.** Tune per-link Trickle bounds from predicted
   stability: chatter faster where topology is genuinely changing, back off
   harder where it is not. Airtime is the scarce resource on LoRa and
   802.15.4 links, so this pays off in a dimension routing quality does not.

## Why it is a good second target

- Narrower blast radius than route selection — (2) changes only timer pacing.
- Reuses the whole pipeline: the same simulator, the same
  `sim/engine/channel.py` ground truth, the same shard format.
- Mobility scenarios (`sim/scenarios/drone_relay.py`) already produce exactly
  the moving-node quality ramps this needs.

## Prerequisites

Same blocker as next-hop selection: router-state introspection through
`PyDriver` (wf-8). Labels need a *future* channel state, so generation must
sample forward in simulation time — a sampling change, not a new data source.

## GitHub discussion

### benj2468 — 2026-10-18

Blocker update, 2026-10-18: wf-8 (projecting router state into Python for feature extraction) is closed, so the PyDriver introspection this was waiting on exists. For wf-10, an adversarial node model also exists now (`sim/src/wayfinder_sim/adversary.py`, `sim/scenarios/red_team.py`), which can supply labelled attack traffic. Still long-horizon research; priority unchanged.

---

_Migrated from GitHub issue [#9](https://github.com/benj2468/wayfinder/issues/9), opened by benj2468._
