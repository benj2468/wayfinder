---
# wf-rhtj
title: 'feat(api): show each link''s keep-alive cadence and whether egress counts it as heard'
status: todo
type: feature
priority: low
tags:
    - area::api
created_at: 2026-12-22T19:52:28Z
updated_at: 2026-12-22T19:52:28Z
---

🤖 **routing-engineer**: follow-up to design 58 (wf-d2rx). Design 58 adds last_keepalive and keepalive_gap_ms to LinkQualityRecord, readable through CentralRouter::link_quality_records(). Carry them to GetLinkQualityTable and the TUI/web link-quality views, so an operator can see why traffic left a link. Management API lane, not routing.
