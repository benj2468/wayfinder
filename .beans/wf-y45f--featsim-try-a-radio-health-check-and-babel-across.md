---
# wf-y45f
title: 'feat(sim): try a radio health check and babel across four joined meshes'
status: todo
type: task
priority: low
tags:
    - agent::ml
created_at: 2027-01-02T07:08:46Z
updated_at: 2027-01-02T07:08:46Z
---

Design 65's failover section leaves two things untried, split from wf-gd3t: a router whose radio dies while its machine stays up (keepalived's track_script on the mesh interface or a ping of the far mesh), and more than two or three meshes whose routers learn routes from each other with Babel or OSPF. Extend sim/scenarios/live_joined.py: cut one radio of the active router, not the machine, and measure the silence with and without a health check; then four meshes with babeld.
