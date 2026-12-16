---
# wf-175
title: 'fix(embedded): board clippy never lints libs/wayfinder-nrf'
status: completed
type: bug
created_at: 2026-11-29T15:49:50Z
updated_at: 2026-11-29T20:48:30Z
---

🤖 **firmware-engineer**: found while working on #174.

`libs/wayfinder-nrf` declares `[lints.clippy]` (`unwrap_used = "deny"`, `expect_used = "deny"`, `all = "deny"`), but nothing in CI or the `just` recipes runs clippy on it.

It is neither a member of the root workspace (it is in `exclude`) nor of a board's workspace. In a verbose `cargo clippy --locked` from `bins/wayfinder-nrf52840`, the board crate goes through `clippy-driver`, while `wayfinder_nrf` is built by plain `rustc`. So its clippy lints are never evaluated, and most of the nRF boards' bring-up code (`node::run`) is in that crate.

`[lints.rust]` (`missing_docs`) is not affected, since rustc applies it.

Not checked: whether the crate has violations today.

A fix is a clippy invocation that includes the crate (for the nRF target), in `clippy-nrf52840` and the matching CI line. The CI line is Ben's.

---

_Migrated from GitHub issue [#175](https://github.com/benj2468/wayfinder/issues/175), opened by benj2468._
