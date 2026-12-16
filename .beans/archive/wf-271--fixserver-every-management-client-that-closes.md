---
# wf-271
title: 'fix(server): every management client that closes without close_notify logs a warn'
status: completed
type: bug
priority: low
tags:
    - 'area::driver'
    - 'effort::S'
created_at: 2026-12-10T06:51:33Z
updated_at: 2026-12-10T15:29:51Z
---

Every `wayfinderctl` invocation against a TLS management listener leaves one `WARN` per connection in the node's log. From the HIL rig's NanoPi, after three `wayfinder-ctl` reads:

```
WARN wayfinder_server::transport: management TLS connection error peer=127.0.0.1:37928 error=peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/
WARN wayfinder_server::transport: management TLS connection error peer=127.0.0.1:37938 error=...
WARN wayfinder_server::transport: management TLS connection error peer=127.0.0.1:37954 error=...
```

## Why it matters

- **It's our own client.** `wayfinder-client` drops the TLS stream without `shutdown()`, so the routine end of every CLI call (and plausibly every dashboard/TUI reconnect) reads as an error.
- **It breaks the logging rule.** Root `CLAUDE.md`: `warn!` is "never reachable by arbitrary remote input". Anyone who can open a TCP connection to `:7700` can produce one of these per connection, and the line goes into the `GetLogs` ring, displacing records an operator wants.
- It trains operators to ignore `WARN` from this module, which also carries real handshake failures.

## Fix

Both halves:

1. **Server** (`libs/wayfinder-server/src/transport.rs`, the `serve_tls_connection` spawn): treat a clean EOF after the handshake, including a missing `close_notify` (`io::ErrorKind::UnexpectedEof`), as a normal close at `debug!`. The management protocol is length-delimited, so a truncation attack on a frame is caught by the framing, not by `close_notify`. Keep `warn!` for what is actually unexpected.
2. **Client** (`libs/wayfinder-client`): `shutdown()` the stream when a query completes, so a well-behaved client is not counted as an EOF at all.

## Failing test first

Server: a client that completes a request and drops the stream without `close_notify` produces no `WARN` (a captured-subscriber test, as the transport tests already do for other records). Client: a completed query sends `close_notify`.

---

_Migrated from GitHub issue [#271](https://github.com/benj2468/wayfinder/issues/271), opened by benj2468._
