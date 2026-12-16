---
# wf-27
title: 'feat: ping tester'
status: completed
type: feature
priority: normal
tags:
    - 'area::routing'
    - 'area::ui'
    - 'effort::M'
created_at: 2026-09-28T04:40:55Z
updated_at: 2026-09-28T04:40:57Z
---

> Imported from GitLab wf-25, opened 2026-08-28, closed 2026-08-29.

I want to be able to "ping" a node in the (T)UI and get similar statistics back from the ping like I can from the `ping` command. We won't be able to do actual ICMP because we don't operate at L3 (no Ip addresses) but we can do it at the router core layer with a custom message destined for the MAC address of the node we are "pinging"

---

_Migrated from GitHub issue [#27](https://github.com/benj2468/wayfinder/issues/27), opened by benj2468._
