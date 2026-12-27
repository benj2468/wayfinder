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

- The feature columns of §7.3 are done, as schema version 6 (versions 3 to 5 were used up by label changes): `generate.router_snapshot` reads the router's ledger (`ml/src/wayfinder_ml/generate.py`), and `delivery_baseline.py` measures what they add. Results are in `ml/README.md`, "What the delivery reports add". The live check (wf-pwgl) is done: the columns add 7 to 8 points against a selective forwarder in a running mesh, and a hand-written rule does as well.
- Still to do: the attack primitives of §7.4 (junk forwarding, frame and report replay, the report-path dropper) in `sim/src/wayfinder_sim/insider.py`.
