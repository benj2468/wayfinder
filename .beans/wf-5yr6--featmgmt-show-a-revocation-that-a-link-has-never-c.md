---
# wf-5yr6
title: 'feat(mgmt): show a revocation that a link has never carried'
status: completed
type: feature
priority: normal
tags:
    - area::mgmt
    - type::security
created_at: 2026-12-25T21:37:45Z
updated_at: 2026-12-25T21:37:45Z
---

A node may hold a revocation that one of its links has no room for: with full certificates that is every BLE link, and with lazy ones a BLE link once 10 groups are joined (wf-anmm). Nodes behind that link keep accepting the revoked member, and the operator sees a healthy link.

`wayfinder-tap` warns about the first case at startup, and a board does not. Before design 45 the link refused such an advert whole, which at least raised its alarm.

**What to build.** Design 68 (PR 598) gives each node a row for every neighbour, saying whether its set of revocations agrees with this node's own. Report a neighbour that still differs after some time, as a gauge or an alarm. This goes with step 4 of design 68 §9, and needs step 3 first. Unlike a count of what was sent, it also shows a lost advert.

Asked for by the security-engineer in review of PR 585, which was closed in favour of design 68.

## Summary of Changes

`GetMetrics` reports two figures, shown by `wayfinderctl metrics`, the TUI and the Prometheus exporter:

- `revocation_mismatch_neighbors`: neighbours whose set of revocations has differed for ten minutes or longer (`libs/wayfinder/src/auth/set_hash.rs`, `long_differing`).
- `revocation_repairs`: how many times the whole set was sent again (`libs/wayfinder/src/auth/set_hash.rs`, `offered`), with a debug log line that names the neighbour.

Not an alarm: a neighbour with a smaller table, or a board without a clock, can differ for good.

**Where it can be read.** `node_metrics` calls both (`libs/wayfinder-server/src/adapter.rs:1165` and `:1169`) and answers `GetMetrics`, so every node with a management port has the figures: `wayfinder-tap`, the nRF52840 DK and dongle, and the three ESP32 boards (which have no radio link yet, so no neighbours to report).

**Where it cannot.** Two boards have no management port:

- STM32WL55: only the debug log line exists, over the debug probe. A release image logs from `info` up and nothing can change that at run time, so it takes a debug build to see it.
- STM32F411: it runs without membership, so it holds no revocations and has nothing to report.
