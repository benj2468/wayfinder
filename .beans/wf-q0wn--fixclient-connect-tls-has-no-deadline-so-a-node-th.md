---
# wf-q0wn
title: 'fix(client): connect_tls has no deadline, so a node that accepts and goes silent hangs the tui and dashboard'
status: todo
type: bug
priority: normal
tags:
    - area::ui
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30. **Not reproduced**: start with a failing test.

**Where.** `libs/wayfinder-client/src/lib.rs:478`.

The TCP connect, the TLS handshake and the authentication reply are all awaited without a limit; `RESPONSE_DEADLINE` covers only `request`. The TUI awaits this inside its event loop in raw mode, so no key works, `q` included. The dashboard holds its connection lock across it.

**Case.** The node is reached through `ssh -L` or a container's port proxy and the far end is hung.

**Smallest fix.** One `timeout(RESPONSE_DEADLINE, ..)` around the whole sequence, inside `connect_tls`.
