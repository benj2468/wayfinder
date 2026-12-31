---
# wf-1gbi
title: 'refactor(link-utils): move rylr998 and blue onto the shared framing'
status: todo
type: task
priority: low
tags:
    - agent::firmware
    - type::refactor
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-31T13:53:59Z
---

Found by the 2026-12-23 repo audit, by reading the code at 166b7d30.

`libs/rylr998/src/link.rs:99` and `libs/blue/src/frame.rs:148` assemble frames and cut fragments by hand. `wayfinder_link_utils::Framing`, which `ieee802154` and `lora-link` use, already does it, and the root `CLAUDE.md` says a rule about valid fragments belongs there.

No difference in behaviour was found today. `blue::build_fragment` lacks the count check `Framing::fragment_body` has; its callers pass the right count.
