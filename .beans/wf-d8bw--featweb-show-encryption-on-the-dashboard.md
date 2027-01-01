---
# wf-d8bw
title: 'feat(web): show encryption on the dashboard'
status: in-progress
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

## Progress

Done: the Security tab has an Encryption panel (off, on, or on with plain
traffic allowed; members not covered; state of each link), fed by
`NodeSnapshot::encryption`. Render and snapshot tests are written and
type-check (`cargo clippy --release -p wayfinder-web --features mock-node
--tests`, clean).

Left: **run those tests.** They never linked or ran: the build box's disk was
full. Run `cargo nextest run -p wayfinder-web --features mock-node --release`.
The wasm (`hydrate`) build was not checked either.
