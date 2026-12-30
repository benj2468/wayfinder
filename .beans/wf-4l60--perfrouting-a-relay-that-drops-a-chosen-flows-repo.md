---
# wf-4l60
title: 'perf(routing): a relay that drops a chosen flow''s reports costs it 37 points, not design 71''s 25'
status: todo
type: task
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-30T18:18:27Z
updated_at: 2026-12-30T18:18:27Z
---

🤖 **ml-engineer**: design 71 §5 priced the waiting report dropper (two relays, M passes S's reports only after carrying 40 frames) at up to 25 points on the chosen flow, on a prototype router. On the built router (sim/scenarios/chosen_flow.py, fb7fdf04, seeds 0-7 on two OGM draws, 730 s, 5 Hz, timing arrival and tick) it is larger: delivered 63% (59 to 69) with 4 of every 8 dropped by number, 70% with 3 of 8, 80-81% with 25% by chance, against 100% with tracking off. S raises data_not_delivered against M in most of those runs (13 of 16 for 4 of 8, which §5 expected to stay quiet), and still sends M about 75% of the flow, because N's alarm is up in every run and neither hop reads usable. Reproduce: uv run python sim/scenarios/chosen_flow.py --jobs 3. Question for the routing-engineer: while both hops are failing, why does the flow stay on the one whose own alarm is up? Part of wf-an5z's evidence.
