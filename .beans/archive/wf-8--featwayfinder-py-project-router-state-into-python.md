---
# wf-8
title: 'feat(wayfinder-py): project router state into Python for ML feature extraction'
status: completed
type: feature
created_at: 2026-09-28T04:39:28Z
updated_at: 2026-09-28T04:39:30Z
---

> Imported from GitLab wf-6, opened 2026-08-06, closed 2026-08-06.

## Why

Blocks the learned-routing training pipeline (`ml/`). Dataset generation needs
each simulated node's *observable* router state — the same state a real node
holds at inference time — and `PyDriver` currently exposes only
`get_egress_interface`.

## What

Add PyO3 bindings projecting the accessors `CentralRouter` already has:

- `originator_table()` → per-originator `last_heard`, `last_seqno`, `max_tq`,
  `best_next_hop`, and the `paths: HVec<NeighborStats, 4>` (each with
  `neighbor_ident`, `last_tq`, `last_seqno`, `last_heard`, `interval_estimate`)
- `link_quality_records()` → `neighbor`, `iface_idx`, `ewma_quality`, `sample_count`
- `neighbor_count()`, `originator_occupancy()`

`wayfinder-server`'s `RouterAdapter` already projects exactly this set for the
management API — this is the same projection over a different boundary, so the
shapes should be lifted from there rather than redesigned.

## Specification

`ml/src/wayfinder_ml/features.py` defines the target dataclasses
(`PathObservation`, `OriginatorObservation`, `LinkObservation`,
`RouterSnapshot`) field-for-field. The transform onto training rows is already
implemented and tested against hand-built snapshots, so this is a wiring job:
populate those dataclasses from a live `PyDriver` and
`ml/src/wayfinder_ml/generate.py::router_snapshot` stops raising.

## Constraint

Read-only introspection. Must not perturb router state or timing — the
features have to describe the same run the labels are drawn from.

---

_Migrated from GitHub issue [#8](https://github.com/benj2468/wayfinder/issues/8), opened by benj2468._
