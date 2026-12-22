---
# wf-ljt8
title: 'perf(router): host unicast forwarding slows as the router grows, with auth off'
status: todo
type: task
priority: low
tags:
    - area::routing
created_at: 2026-12-22T17:29:40Z
updated_at: 2026-12-22T17:29:44Z
---

Found while measuring PR #476 (design 36's delivery ledger). host/unicast_forward (auth off, so no auth code runs) slows with the router's static size alone: at merge-base c35462cf it is ~4.87 µs; adding an unused 64 KiB HVec<[u8; 64], MAX_NEIGHBOR_KEYS> field to OgmAuth makes it ~5.42 µs, the same +0.45-0.55 µs that #476's ledger (1024 rows x 64 B on the host profile) costs. Sizing that ledger at 512 / 1024 / 2048 rows gives ~5.15 / ~5.5 / ~6.25 µs; at 1 row it matches the base. Moving the auth field to the end of CentralRouter does not help. No per-frame memcpy/memset of the router was found in handle_mesh_frame's disassembly (aarch64 bench host, no perf available). Suspects: TLB or huge-page placement of the boxed router's hot fields. Worth knowing because every future table added to OgmAuth or CentralRouter will pay the same, on a path that does not touch it. Reproduce: CC=cc cargo bench -p wayfinder-bench --bench host -- unicast_forward, with and without the padding field.
