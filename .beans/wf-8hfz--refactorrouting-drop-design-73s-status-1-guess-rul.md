---
# wf-8hfz
title: 'refactor(routing): drop design 73''s status 1 guess, rule 1 and the status 1 column once every team node has step 1'
status: todo
type: task
priority: low
tags:
    - agent::routing
created_at: 2026-12-31T13:36:35Z
updated_at: 2026-12-31T14:10:29Z
blocked_by:
    - wf-rjwp
---

Design 73 decision 5 (docs/design/73-mark-a-route-given-up.md §3.5) keeps the status 1 guess, rule 1 and the status 1 column only while a rollout mixes firmware, and removes all three in the first change after every node the team runs has step 1 (wf-rjwp). That change also settles what a receiver reads status 1 as afterwards: rule 6 still writes status 1 on ordinary paths (a path that brought an older number), so reading it as a mark with no bits (TQ 0, given up) would refuse what the status 1 column takes today. Done when the three are removed and the reading is chosen with §10's loop run for all eight cases, its counts in the PR.
