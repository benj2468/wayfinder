---
# wf-7
title: 'driver: send() link errors crash the process while recv() errors are silently swallowed'
status: completed
type: task
created_at: 2026-09-28T04:39:24Z
updated_at: 2026-09-28T04:39:26Z
---

> Imported from GitLab wf-5, opened 2026-07-10, closed 2026-07-18.

## Summary

`wayfinder-driver`'s event loop has an inconsistent error-handling posture
for mesh link I/O errors, found during review of GitLab !44 (the `Rylr998` link
transport with auto-reconnect).

## Details

In `libs/wayfinder-driver/src/driver.rs`, `dispatch()` calls
`iface.send(mac, &data).await?` at three call sites (unicast, multicast
fanout, broadcast — around lines 641, 653, 659). Since `LinkError` derives
`thiserror::Error`, the `?` converts cleanly to `anyhow::Error` and
propagates all the way up through `dispatch` → `run_once` → `run()` →
`wayfinder-tap::main()`, which calls `driver.run().await` directly. **A
single link send I/O error exits the whole node process.**

Meanwhile, `recv()` errors on the *same* event loop
(`driver.rs`, `run_once`, around line 259) are silently discarded via
`iface.recv().await.map(...).ok()` — turning any error, including one worth
an operator's attention, into a silent no-op with no log line at all.

This is inconsistent (crash vs. silently-ignore for the same class of error
on the same loop) and, worse, undercuts any link implementation designed to
recover from a transient I/O error and retry on the next call — a transient
`send()` failure crashes the node before that retry logic ever gets a
chance to run. This was flagged specifically because `ReconnectingRylr998Link`
(added in GitLab !44) is built around exactly that shape: return `Err(LinkError::Io)`
promptly and let the next `send`/`recv` call retry after reconnecting. On the
send path, that retry may currently be unreachable in production.

## Suggested fix

- `send()` errors on a link should not crash the node. Mirror `recv()`'s
  posture (log and continue) rather than propagating through `?`, or at
  least distinguish a transport-level `Io` error (recoverable, log and
  continue) from something more fundamental.
- `recv()` errors should not be silently swallowed with no log line — per
  CLAUDE.md's logging guidance, a handled-and-retried I/O error is at least
  `warn!`.
- Consider whether the two paths should share one error-handling policy for
  link I/O, rather than diverging as they do today.

## References

- MR GitLab !44: GitLab GitLab !44
- `libs/wayfinder-driver/src/driver.rs`

---

_Migrated from GitHub issue [#7](https://github.com/benj2468/wayfinder/issues/7), opened by benj2468._
