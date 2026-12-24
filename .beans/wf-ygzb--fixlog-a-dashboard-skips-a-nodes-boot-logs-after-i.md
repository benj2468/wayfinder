---
# wf-ygzb
title: 'fix(log): a dashboard skips a node''s boot logs after it restarts'
status: completed
type: bug
priority: normal
tags:
    - area::mgmt
    - effort::S
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:19:05Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `a_client_from_before_a_restart_gets_the_boot_records` in `libs/wayfinder-log/src/ring.rs`.

**Where.** `libs/wayfinder-log/src/ring.rs:196`, `since_within`.

A restarted node numbers records from 0. A client still asking from 5000 gets nothing, `dropped = 0`, and the current `next_seq`, so it never shows the records that say why the node came back, and no gap either.

**Smallest fix.** Treat `since_seq > self.next_seq` as 0. `since_seq_beyond_the_end_returns_nothing` pins today's answer and changes with it.

## Summary of Changes

A `since_seq` the ring has not reached yet is read as 0. A restarted node that has already logged past the old position still cannot be told apart from one that kept running; that would need a boot number in the reply.
