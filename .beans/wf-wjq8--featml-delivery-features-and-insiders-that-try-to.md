---
# wf-wjq8
title: 'feat(ml): delivery features, and insiders that try to fool delivery reports'
status: todo
type: feature
tags:
    - area::ml
    - area::sim
created_at: 2026-12-22T20:09:26Z
updated_at: 2026-12-22T20:09:26Z
parent: wf-7m5g
blocked_by:
    - wf-mcj9
---

PR F of design 46 §9.4: the schema v3 columns and the attack primitives of §7.3 and §7.4. The packet types are already in `forge.py` and `insider.py` (wf-mcj9).

## Progress

- The feature columns of §7.3 are done, as schema version 6 (versions 3 to 5 were used up by label changes): `generate.router_snapshot` reads the router's ledger (`ml/src/wayfinder_ml/generate.py`), and `delivery_baseline.py` measures what they add. Results are in `ml/README.md`, "What the delivery reports add". The live check is wf-pwgl.
- Still to do: the attack primitives of §7.4 (junk forwarding, frame and report replay, the report-path dropper) in `sim/src/wayfinder_sim/insider.py`.
- The report-path dropper is done: `insider.ReportDropper`, run by `sim/scenarios/delivery_rank_shadow.py` as the arms `drops reports` and `waits, …` (with `--late`, to 240 s). On random fields it makes honest hops look bad (four such radios raise what a report-based rule would move from 2.3% to 8.2% of packets), and in the worst arm that would cost half a point of delivery on average (four that wait and drop 25%: -0.5 [-1.0, 0.0]). Radios that drop 3 of every 8 frames by number cost the rule 0.4 points with one captured and nothing measurable with four; at 4 of every 8 the rule gains (+0.7 and +2.2). Of the line above, junk forwarding, and frame and report replay are left. So is a layout where the reports' way back crosses the dropper and the data does not, and nodes that share one relay: wf-mg58 (in #621) asks for both.
