---
# wf-s7uv
title: 'test(red-team): a report dropper off the data''s path draws the flow onto itself over lossy links'
status: todo
type: task
tags:
    - agent::security
created_at: 2027-01-01T01:19:59Z
updated_at: 2027-01-01T01:19:59Z
---

🤖 **ml-engineer**: proposed red-team case, from sim/scenarios/report_path_blame.py (wf-wjq8).

attack_insider_drops_delivery_reports runs _report_path_run on perfect wires, where the false alarm against good never moves the data, so it reads BY DESIGN. With 5% or 10% loss on every link (the same four radios, ReportDropper, seeds 0-19, two OGM-schedule draws, tick and arrival timing, on ffb87d09), the data ends on field-relay-hq in 16 of 158 asymmetric runs, and in none of 158 with relay honest. Every moved run went onto relay, the captured radio. Once it carries the flow it passes its reports and looks honest.

That is design 71 §5's chosen flow by another road: the attacker does not need every report to cross it up front, only loss for cover. This relay carries the data it draws, so delivery is unchanged (0.90 and 0.81, as the links give); one that then drops it has first drawn the flow to itself.

Suggested case: _report_path_run with a lossy channel (report_path_blame.LossyOneWay(poorer_east, 0.05)), judged over seeds by how often the data ends on relay, GAP if it ever does. Reproduce: run_one('drops reports', 0.05, 'tick', 1) in sim/scenarios/report_path_blame.py moves; run_one('honest', 0.05, 'tick', 1) does not.
