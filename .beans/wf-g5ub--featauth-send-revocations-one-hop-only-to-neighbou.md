---
# wf-g5ub
title: 'feat(auth): send revocations one hop, only to neighbours that lack them'
status: todo
type: feature
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-26T15:51:25Z
updated_at: 2026-12-26T15:51:25Z
---

Build design 68 (docs/design/68-one-hop-revocations.md), in the four steps of its section 9.

A relay strips every revocation from the adverts it passes on. Each node carries the records in its own adverts, and only while a direct neighbour's set hash (two unused header bytes, signed) differs from its own.

Replaces the per-link trimming of PR 585 and builds the repair design 48 proposed.
