---
# wf-a9ce
title: 'fix(server): a failed accept on the management port stops the whole node'
status: completed
type: bug
priority: normal
tags:
    - area::auth
created_at: 2026-12-22T05:00:00Z
updated_at: 2026-12-22T05:00:00Z
---

🤖 **security-engineer**: found by reading the code on a bug hunt for Ben, then reproduced against a real `wayfinder-tap`.

**What happened.** The management listener returned the first error `accept` gave it. The node treats that task ending as fatal, so it exited and stopped routing.

**Reproduced.** With the file descriptor limit lowered to 24 to make it quick, 19 open connections ended the process with `Too many open files (os error 24)`. At a usual limit of 1,024 the caps on strangers keep an outsider from reaching this; it takes a leak, or many authorized connections.

## Summary of Changes

The listener now waits 100 ms and tries again, logging one warning per run of failures. In the same reproduction the node kept running and accepted connections again once the others closed.
