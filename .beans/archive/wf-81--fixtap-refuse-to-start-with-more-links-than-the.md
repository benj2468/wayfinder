---
# wf-81
title: 'fix(tap): refuse to start with more links than the router profile has interfaces'
status: completed
type: bug
priority: normal
tags:
    - 'area::driver'
    - 'effort::S'
created_at: 2026-10-01T05:06:56Z
updated_at: 2026-10-03T16:02:41Z
---

`Driver::new` accepts more mesh links than the router profile has interfaces (`R::INTERFACES`), and the only signal is a single startup `warn!`.

For any link at an index `>= R::INTERFACES`:
- `set_link_features` is a no-op, and `link_features()` falls back to `unwrap_or_default()`, which means full participation. A link configured as a read-only tap (`tx_data: false`, `rx_ogm: false`, …) therefore carries every traffic class.
- Its Trickle schedule, keepalive and name are dropped too.
- `SetConfig` can't fix it at runtime; it rejects the index as out of range (`adapter.rs`).

No shipped profile hits this today (`default` and `host` both have 8 interfaces), but design 26 made the bound per-profile, so a smaller profile hits it sooner.

**Fix:** `wayfinder-tap` should refuse to start when `config.links.len() > <TapRouter as RouterOps>::INTERFACES`, as an invalid config at `error!`. Possibly `Driver::new` should return a `Result` instead of warning.

Found in the second-opinion review of #80.

---

_Migrated from GitHub issue [#81](https://github.com/benj2468/wayfinder/issues/81), opened by benj2468._
