---
# wf-gd3t
title: 'docs(sim): show two meshes joined by linux routers'
status: completed
type: task
priority: normal
tags:
    - effort::S
    - agent::ml
created_at: 2026-12-25T00:54:02Z
updated_at: 2027-01-02T07:08:58Z
---

🤖 Part of design 65; build it once that is merged.

- A live scenario like `sim/scenarios/live_mesh.py`: two meshes, two router namespaces, `keepalived`, a ping across, and an option to cut a router. The prototype is `design-65/live.py` on `claude/project-thread-9jda7c`.
- A short guide: recommended mesh sizes, one subnet per mesh, default gateway, and the VRRP settings that worked (unicast peers, one sync group).
- Try a health check for a radio that dies while its machine stays up, and Babel or OSPF with four meshes.

## Summary of Changes

`sim/scenarios/live_joined.py` runs design 65 §2 live: two meshes, two router
namespaces each forwarding IPv4 between its two nodes and running keepalived
(`run_live`, whose `keepalived_conf` writes the settings), a ping from `a` to
`b`, and `--cut-router` to power the active router off. It runs rootless in a
user namespace. `sim/tests/test_live_joined.py` checks the scene and the
settings on the simulated clock, and the ping across the cut where namespaces
and keepalived are available. The guide is the "With real Linux routers" part
of `sim/README.sim.md`'s "Small meshes joined by Linux gateways": sizes, one
subnet per mesh, default gateway, and the VRRP settings. Seeds 0 to 4: TTL 63,
median 8.1 to 8.3 ms, longest silence across the cut 3.1 s (3.7 s on one).
The health check and Babel/OSPF with four meshes moved to wf-y45f.
