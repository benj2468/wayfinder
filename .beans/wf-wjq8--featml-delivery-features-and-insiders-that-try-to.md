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

Junk forwarding is done, although the "Still to do" line under Progress still names it: `Insider.junk_forwarding`, applied by `Simulation._junked` and run on the signed field grid by `sim/scenarios/delivery_reports.py`. The source's router flags it about as fast as plain dropping, in 40 of 40 runs. On an open mesh it reads as delivered, as design 46 §4.2 says.

Frame and report replay is done too: `Simulation.replay` sends a recorded frame again under a fresh hop counter, signed with the captured radio's key. On the signed field grid (`delivery_reports.py`, 40 runs of each arm) replays do not hide a dropper, which is flagged about as fast as without them, and blame no honest hop. A recording from before the source rebooted changes nothing. Replays that hold all 32 of the destination's rows make a source that starts afterwards read its honest hop as failing, as design 46 §4.4 predicts; with 31 held it does not (`sim/tests/test_replay.py`).

## Progress

- The feature columns of §7.3 are done, as schema version 6 (versions 3 to 5 were used up by label changes): `generate.router_snapshot` reads the router's ledger (`ml/src/wayfinder_ml/generate.py`), and `delivery_baseline.py` measures what they add. Results are in `ml/README.md`, "What the delivery reports add". The live check is wf-pwgl.
- Still to do: the attack primitives of §7.4 (junk forwarding, frame and report replay, the report-path dropper) in `sim/src/wayfinder_sim/insider.py`.
