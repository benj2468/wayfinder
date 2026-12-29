---
# wf-okch
title: 'feat(auth): end-to-end tags for tracked data and delivery reports'
status: completed
type: feature
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T22:48:00Z
parent: wf-7m5g
---

PR T of design 46 §9.4: `tag_data`/`verify_data` and `tag_report`/`verify_report` in `libs/wayfinder/src/auth/pairwise.rs`, over the existing pairwise key (§3.1, §3.3). Test 5c's pinned vectors and the tag halves of 5 and 5b. Nothing calls them until B.

## Summary of Changes

Shipped in #490, in `libs/wayfinder/src/auth/end_to_end.rs` rather than
`pairwise.rs`. Tags for tracked data and delivery reports over the existing
pairwise key, with their own domain separation and pinned vectors.
