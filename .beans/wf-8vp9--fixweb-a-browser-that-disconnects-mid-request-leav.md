---
# wf-8vp9
title: 'fix(web): a browser that disconnects mid-request leaves its reply for the next request on the shared connection'
status: completed
type: bug
priority: high
tags:
    - area::ui
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-24T03:19:05Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Reproduced** by `an_abandoned_request_does_not_answer_the_next_one` in `bins/wayfinder-web/tests/conn.rs`.

**Where.** `bins/wayfinder-web/src/conn.rs:286`, `NodeConnection::run`.

When the server function's future is dropped during `op(client).await`, the client stays in `guard.client` with one reply unread. The next request reads that reply as its own. An `Empty` left over makes a refused mutation, such as a revoke, look successful until a type mismatch forces a reconnect.

`run`'s doc comment names the hazard, but handles only returned errors, not cancellation.

**Smallest fix.** `guard.client.take()` before `op`, and put it back only on success or a sound error. `bins/wayfinder-ctl/src/exporter.rs` already does this.

## Summary of Changes

`NodeConnection::run` takes the client out for the length of an exchange and puts it back only after a success or a refusal read whole, so an abandoned request costs a reconnect instead of leaving its reply for the next one.
