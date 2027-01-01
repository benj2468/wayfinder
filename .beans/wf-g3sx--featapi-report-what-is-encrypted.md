---
# wf-g3sx
title: 'feat(api): report what is encrypted, with a cli command'
status: completed
type: feature
priority: normal
tags:
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:57Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
    - wf-b7rd
---

🤖 Design 70 §7. For each member: whether its traffic is encrypted, last handshake, bytes. For each link: keys held and frames refused. In `check` mode, how much went plain. It never returns a key.

## Summary of Changes

`GetEncryptionStatus` (Admin, SelfKey, Viewer) and `wayfinderctl encryption`.

- Per member: whether a session is established, last handshake age, bytes
  sealed and opened (`Encryptor::members`, published once a second by
  `wayfinder-tap` through `RouterHandle::with_end_to_end`).
- Per interface: keys held, frames refused, and in check mode the frames also
  sent plain and the plain frames let in (`CentralRouter::encryption_link`).
- End-to-end counts for the node: plain sent and accepted, and each refusal.
- No field can hold a key: a test reads the proto and allows `mac` as the only
  bytes field.

Called from:

- `bins/wayfinder-ctl/src/lib.rs:839`: `wayfinderctl encryption` reads it.
- `libs/wayfinder-server/src/adapter.rs:973`: the router's half, joined with
  the end-to-end half; `libs/wayfinder-server/src/router_handle.rs:377` serves
  it on the host.
- `bins/wayfinder-tap/src/main.rs:1475,1520` and
  `bins/wayfinder-tap/src/encrypt.rs:198`: the tap publishes the end-to-end
  half, the only place it reaches a server.
- `libs/wayfinder-driver-core/src/lib.rs:1476,1480,1555`: the per-link
  refusals and plain frames let in, counted in every shell.

Not added: a TUI panel and Prometheus series. No board was run (hardware
freeze); no board enables `encryption` (wf-q8hw).

