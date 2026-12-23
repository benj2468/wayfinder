---
# wf-ygzb
title: 'fix(log): a dashboard skips a node''s boot logs after it restarts'
status: todo
type: bug
priority: normal
tags:
    - area::mgmt
    - effort::S
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced**: start with a failing test.

**Where.** `libs/wayfinder-log/src/ring.rs:196`, `since_within`.

A restarted node numbers records from 0. A client still asking from 5000 gets nothing, `dropped = 0`, and the current `next_seq`, so it never shows the records that say why the node came back, and no gap either.

**Smallest fix.** Treat `since_seq > self.next_seq` as 0. `since_seq_beyond_the_end_returns_nothing` pins today's answer and changes with it.
