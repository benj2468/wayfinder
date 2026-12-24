---
# wf-oejs
title: 'fix(batman): a neighbour whose keep-alives are switched off is treated as failing for up to 24 hours'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `a_neighbor_that_switched_keepalives_off_is_not_failing_for_good` in `libs/batman/src/engine.rs`.

**Where.** `libs/batman/src/engine.rs:866`, `keepalive_missed`.

Once a neighbour has been heard sending keep-alives, silence counts against it until the 24-hour stamp ceiling drops the entry. Switching keep-alives off, which the management API offers, zeroes `effective_tq` for every path through it, although its OGMs still arrive.

**Smallest fix.** In `purge_stale`, drop a keep-alive entry that has been silent longer than the OGM budget. Check this against long learned intervals, which `path_stale` uses.
