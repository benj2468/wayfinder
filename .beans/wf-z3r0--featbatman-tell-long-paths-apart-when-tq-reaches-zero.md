---
# wf-z3r0
title: 'feat(batman): tell long paths apart when their tq reaches zero'
status: todo
type: feature
priority: normal
tags:
    - area::routing
    - effort::M
created_at: 2026-12-23T07:00:00Z
updated_at: 2026-12-23T07:00:00Z
---

The hop penalty takes a flat 10 off a TQ of 255, on top of the link's own loss, so on fields of three to seven hops the TQ of a long path often reaches zero. Every path then ties, and the ranking says nothing. In about 57% of the time deep fields spend in loops, a TQ in the loop is at or near zero (wf-l00p, design 47 section 11).

Tried once in the simulator, not kept: a penalty that shrinks as the TQ falls. On top of wf-l00p's rule it adds 0.8 points of working routes on still deep fields (seeds 0-39) but loops more there (0.319% against 0.218%) and on moving ones (0.348% against 0.229%).

A mesh with nodes on both versions would compare TQs from two scales, so this needs a short design first.
