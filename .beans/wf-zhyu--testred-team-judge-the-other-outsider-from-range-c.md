---
# wf-zhyu
title: 'test(red-team): judge the other outsider-from-range cases over a seed sweep'
status: todo
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-16T07:35:16Z
updated_at: 2026-12-16T07:35:16Z
---

attack_outsider_from_range_buys_cert_requests read HELD on seed 0 alone and GAP on seeds 1-5 under the same code (fixed on agent/security/cert-request-seed-sweep). forges_nothing, spends_airtime and names_fresh_originators still run seed 0 only through _outsider_sweep / _outsider_run. Run each over OUTSIDER_SEEDS (skipping QuietMinuteLost seeds) and confirm or correct its verdict; forges_nothing's quarter-over bound on total member frames has the same exposure to the quiet minute's Trickle phase.
