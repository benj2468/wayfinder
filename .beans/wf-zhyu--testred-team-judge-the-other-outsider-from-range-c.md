---
# wf-zhyu
title: 'test(red-team): judge the other outsider-from-range cases over a seed sweep'
status: completed
type: task
priority: normal
tags:
    - area::sim
created_at: 2026-12-16T07:35:16Z
updated_at: 2026-12-19T19:30:53Z
---

attack_outsider_from_range_buys_cert_requests read HELD on seed 0 alone and GAP on seeds 1-5 under the same code (fixed on agent/security/cert-request-seed-sweep). forges_nothing, spends_airtime and names_fresh_originators still run seed 0 only through _outsider_sweep / _outsider_run. Run each over OUTSIDER_SEEDS (skipping QuietMinuteLost seeds) and confirm or correct its verdict; forges_nothing's quarter-over bound on total member frames has the same exposure to the quiet minute's Trickle phase.

Use the same floor the certificate-request case now has: at least half the seeds must measure, or the case raises. And find out why seeds 6, 16 and 19 skip: on them a quiet two-node LoRa mesh delivers under 90% between 60 and 120 s, in all 12 runs. Say whether that is slow convergence or something worse before relying on the skip.

## Summary of Changes

The forgery, airtime and fresh-originator outsider cases now take `seeds` and
run over `OUTSIDER_SEEDS` through one cached `_outsider_sweep`, with the same
half-the-seeds floor as the certificate-request case. Their verdicts held on
all 17 measured seeds (HELD, BY_DESIGN, GAP); design 09 §8.13 records the
spread. Seeds 6, 16 and 19 skip because the members' tick grids start 2 to
9 ms apart and `hq` keys up inside `field`'s data frames (half duplex, no
listen-before-talk): routes are up from 20 s, so it is neither slow
convergence nor a protocol fault. A seed now skips only when every lost
quiet-minute frame was overlapped by `hq`'s own transmission; any other loss
raises.
