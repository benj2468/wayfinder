---
# wf-213
title: 'feat(metrics): surface a link''s own counters through the management api (design 38 §8)'
status: todo
type: feature
created_at: 2026-12-03T16:05:28Z
updated_at: 2026-12-03T16:05:28Z
---

🤖 **firmware-engineer**: design 38 (PR #212) §8 gives the ESP-NOW link five counters on its own struct: `unicast_unacked`, `peer_fallback_broadcast`, `peer_demoted`, `rx_foreign` and `rx_malformed`. Until this issue is done they are readable only as a `debug!("espnow counters")` line through `GetLogs`, emitted at the OGM cadence when one has changed.

An operator or an app on top of the mesh would want them as metrics: `unicast_unacked` and `peer_demoted` say a next hop has gone quiet before TQ does, and `rx_foreign` says the channel is shared with other ESP-NOW traffic.

Surfacing them is an `add-metric` change through the routing core and the management API (proto → service → `RouterAdapter` → client → TUI), which is outside the firmware lane. It needs a way for a link to hand per-medium counters to the router, which no `LinkT` has today, so it likely wants a short design of its own covering every medium's link counters, not only ESP-NOW's. Prefer rates (`RateEstimator`) over the raw totals, per root `CLAUDE.md`.

Blocked on design 38 being accepted and its PR 1 (`libs/espnow-link`) landing.

---

_Migrated from GitHub issue [#213](https://github.com/benj2468/wayfinder/issues/213), opened by app/crew-benj2468._
