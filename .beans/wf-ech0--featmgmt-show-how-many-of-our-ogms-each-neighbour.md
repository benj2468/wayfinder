---
# wf-ech0
title: 'feat(mgmt): show how many of our OGMs each neighbour echoes'
status: todo
type: feature
priority: normal
tags:
    - area::mgmt
created_at: 2026-12-22T22:40:00Z
updated_at: 2026-12-22T22:40:00Z
---

Design 41 §7: which neighbours are lossy is a number an operator wants, and no view shows it. The link-quality table shows signal, not delivery. `CentralRouter::echo_ratio(neighbor)` already returns `(echoed, sent)`; carry it to the management API, the CLI, the TUI and the web dashboard (the `add-metric` skill has the steps). `None` means unknown, and is always the answer on an authenticated mesh.

Per-path TQ needs the same view. An entry's `tq` is now the scaled `max_tq`, but the paths under it still list the unscaled `last_tq` (`libs/wayfinder-server/src/adapter.rs:790`). So a route can show 27 while its selected path shows 137, or a path at 137 can lose to one at 117 with nothing to explain it. Show the scaled value beside the raw one.
