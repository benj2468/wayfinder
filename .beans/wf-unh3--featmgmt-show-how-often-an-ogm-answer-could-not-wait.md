---
# wf-unh3
title: 'feat(mgmt): show how often an OGM answer could not wait'
status: todo
type: feature
priority: low
tags:
    - area::mgmt
created_at: 2026-12-23T01:00:00Z
updated_at: 2026-12-23T01:00:00Z
---

`CentralRouter::refloods_unheld` counts the re-floods and `OgmEcho`s that left without their random wait because the queue was full or the OGM too long (design 60 §4). A fast climb means neighbours may be colliding again. Nothing outside the router reads it yet. Surface it as a time-decayed rate through the management API, the TUI Metrics tab and the exporter (`add-metric` skill).
