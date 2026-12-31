---
# wf-ot09
title: 'feat(auth): surface the cert-request budget''s denial rate through the management api'
status: todo
type: feature
priority: low
tags:
    - agent::security
created_at: 2026-12-20T22:14:50Z
updated_at: 2026-12-31T13:53:59Z
---

Design 39 §7 asks for `cert_req_budget_denied_rate` wherever `cert_req_tx_rate` is surfaced (add-metric path: proto, RouterAdapter, client, TUI Metrics tab). The estimator and the `OgmAuth::cert_req_budget_denied_rate` accessor landed with design 39; the CentralRouter accessor and everything from the proto up did not, to keep that PR to auth/. Also: design 39 test 10 (the relayed-announcement integration test on the small capacity profile) was not added either; it belongs with this follow-up or its own.
