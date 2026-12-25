---
# wf-gd3t
title: 'docs(sim): show two meshes joined by linux routers'
status: todo
type: task
priority: normal
tags:
    - area::sim
    - effort::S
created_at: 2026-12-25T00:54:02Z
updated_at: 2026-12-25T00:54:02Z
---

🤖 Part of design 65; build it once that is merged.

- A live scenario like `sim/scenarios/live_mesh.py`: two meshes, two router namespaces, `keepalived`, a ping across, and an option to cut a router. The prototype is `design-65/live.py` on `claude/project-thread-9jda7c`.
- A short guide: recommended mesh sizes, one subnet per mesh, default gateway, and the VRRP settings that worked (unicast peers, one sync group).
- Try a health check for a radio that dies while its machine stays up, and Babel or OSPF with four meshes.
