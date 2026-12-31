---
# wf-f1qp
title: 'feat(metrics): show how often a better path displaces one in a full record'
status: todo
type: feature
priority: low
tags:
    - agent::routing
created_at: 2026-12-24T18:59:51Z
updated_at: 2026-12-31T13:53:59Z
---

🤖 **routing-engineer**: design 43 section 7 (wf-230) counts it in the router (`CentralRouter::path_displacements`), and nothing reads it yet. Left: the proto field, `RouterAdapter`, the client and the TUI Metrics tab. A sustained climb says a node hears more than four routes to its originators, which is what would justify a larger table on a board (wf-72).
