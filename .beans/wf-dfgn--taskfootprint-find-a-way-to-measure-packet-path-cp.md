---
# wf-dfgn
title: 'task(footprint): find a way to measure packet-path cpu on a cortex-m'
status: todo
type: task
priority: low
tags:
    - agent::footprint
    - type::footprint
    - area::embedded
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-28T03:35:56Z
---

What `wayfinder-bench` can and cannot say about a Cortex-M:

- Is a deterministic instruction count feasible as a gate, in the way `bench-alloc` counts allocations?
- What would a cycle measurement on the rack (DWT `CYCCNT`) need?

Ends in beans for the owners, not in a harness. wf-220 is a related cycle count, for the link-layer AEAD.

Was P.5 of the agent roadmap.
