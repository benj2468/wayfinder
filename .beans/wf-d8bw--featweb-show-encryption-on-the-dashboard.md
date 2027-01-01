---
# wf-d8bw
title: 'feat(web): show encryption on the dashboard'
status: completed
type: feature
priority: normal
tags:
    - effort::S
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:58Z
parent: wf-w1rg
blocked_by:
    - wf-g3sx
---

🤖 Design 70 §7. Show what wf-g3sx reports, in plain words: on or off, and which members or links are not covered.

## Summary of Changes

The Security tab has an Encryption panel (PR #749): off, on, or on with plain
traffic still allowed; the members this node has no end-to-end session with
yet; and each link as covered, without neighbour keys yet, or carrying plain
traffic since start. It is drawn by `encryption_report`, called at
`bins/wayfinder-web/src/components/security.rs:336`, from
`NodeSnapshot::encryption`, filled by `GetEncryptionStatus` at
`bins/wayfinder-web/src/snapshot.rs:175`. Pinned by the `security_*`
encryption tests in `tests/render.rs` and by `tests/snapshot.rs`.

A member without a session is not called uncovered: a session starts with the
first unicast, so only the link counters say whether anything went plain.
