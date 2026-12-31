---
# wf-v17i
title: 'chore(shark): show design 73''s route status, and call the record RouteVia in the dissector and the proto'
status: todo
type: task
priority: low
tags:
    - agent::routing
created_at: 2026-12-31T15:05:38Z
updated_at: 2026-12-31T15:05:38Z
---

Design 73 §10 renames PrevSender to RouteVia and has the dissector show the route status. The Rust crates were renamed and the status built in the PR for wf-rjwp. Still left: libs/wayfinder-shark/wayfinder.lua (0x84 is labelled 'Previous Sender' and the header's version, now the route status of §3.1, is not decoded: 1 unsaid, 2 in good order, 0x80|bits given up by that node) with its tests in libs/wayfinder-shark/tests/test_ogm_dissector.py, and one comment in libs/wayfinder-protos/protos/wayfinder/v1alpha/wayfinder.proto (line ~2470) that names PrevSender. The proto is the wire crate, so that part waits for Ben.
