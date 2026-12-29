---
# wf-g25b
title: 'fix(mgmt): say when a node has too many groups for a link'
status: todo
type: bug
priority: low
tags:
    - area::driver
created_at: 2026-12-27T17:30:00Z
updated_at: 2026-12-27T17:30:00Z
---

On an authenticated mesh, a node in more than 25 multicast groups can't fit them beside a signature in a BLE frame. Since wf-xw0d and wf-anmm such a node keeps its route over the link, but its groups never cross it (design 45 §3.7). Nodes on the far side send it no multicast traffic, and nothing reports it. Before, the link counted an error per advert.

`warn_undersized_links` in `libs/wayfinder-driver` already runs when the groups change, so it can warn there too. Boards don't run it, so an alarm may be the better place.
