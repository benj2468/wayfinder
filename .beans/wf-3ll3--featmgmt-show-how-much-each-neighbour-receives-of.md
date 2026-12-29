---
# wf-3ll3
title: 'feat(mgmt): show how much each neighbour receives of what is sent to it'
status: todo
type: feature
priority: low
tags:
    - area::auth
    - area::mgmt
created_at: 2026-12-26T07:08:38Z
updated_at: 2026-12-26T07:08:38Z
---

The rest of design 36 §6. The router counts, for each neighbour, the data frames it sent and the share the neighbour reports, and it refuses a neighbour that receives too little. An operator sees only the `next_hop_not_delivering` alarm.

Show in the security view, for each neighbour: the last judged share, its strikes, and whether it is refused now. Add how full the ledger is, and a count of rows refused because every one is held by a failing neighbour, which is only a `trace!` line today (`OgmAuth::evictable`). Follow the `add-metric` skill.
