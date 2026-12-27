---
# wf-8vmr
title: 'fix(routing): the board router''s size pin fails when wayfinder is tested alone'
status: todo
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-27T22:18:21Z
updated_at: 2026-12-27T22:18:21Z
---

🤖 **security-engineer**: found while raising the bound in #627.

`embedded_router_size_is_pinned` (`libs/wayfinder/src/capacity_tests.rs`) gives a different size depending on which crates are built with it:

| Command | `main` at 2842c6cb | with #627 | bound on `main` / with #627 |
|---|---|---|---|
| `cargo nextest run -p wayfinder embedded_router_size` | 16,800 B, fails | 16,864 B, fails | 16,672 B / 16,736 B |
| `cargo nextest run -p wayfinder -p wayfinder-test` | passes | passes | the same |

The second command turns on more Cargo features, among them `std` on `wayfinder`. Which one makes the router 128 B smaller has not been checked.

So anyone who tests the crate alone sees a failure they did not cause, and the pin does not say which size a board gets.

Done when the test gives the same verdict with both commands.
