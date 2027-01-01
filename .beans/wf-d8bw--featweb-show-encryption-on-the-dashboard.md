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

The off and strict render tests assert the exact `Field` markup, so neither
is satisfied by another mode's wording. That markup has not been checked
against real SSR output.

Left: **run the tests.** `cargo nextest run -p wayfinder-web --features
mock-node --release` runs out of disk on the build box while compiling
dependencies (about 620 MB free), so no test has linked or run. The clippy
run above, with `--tests`, is clean. The wasm (`hydrate`) build is also not
checked, for the same reason.
