---
# wf-wjq8
title: 'feat(ml): delivery features, and insiders that try to fool delivery reports'
status: completed
type: feature
priority: normal
tags:
    - agent::ml
created_at: 2026-12-22T20:09:26Z
updated_at: 2027-01-01T21:47:06Z
parent: wf-7m5g
blocked_by:
    - wf-mcj9
---

PR F of design 46 §9.4: the schema v3 columns and the attack primitives of §7.3 and §7.4. The packet types are already in `forge.py` and `insider.py` (wf-mcj9).

Junk forwarding is done: `Insider.junk_forwarding`, applied by `Simulation._junked` and run on the signed field grid by `sim/scenarios/delivery_reports.py`. The source's router flags it about as fast as plain dropping, in 40 of 40 runs. On an open mesh it reads as delivered, as design 46 §4.2 says.

Frame and report replay is done too: `Simulation.replay` sends a recorded frame again under a fresh hop counter, signed with the captured radio's key. On the signed field grid (`delivery_reports.py`, 40 runs of each arm) replays do not hide a dropper, which is flagged about as fast as without them, and blame no honest hop. A recording from before the source rebooted changes nothing. Replays that hold all 32 of the destination's rows make a source that starts afterwards read its honest hop as failing, as design 46 §4.4 predicts; with 31 held it does not (`sim/tests/test_replay.py`).

## Progress

- The feature columns of §7.3 are done, as schema version 6 (versions 3 to 5 were used up by label changes): `generate.router_snapshot` reads the router's ledger (`ml/src/wayfinder_ml/generate.py`), and `delivery_baseline.py` measures what they add. Results are in `ml/README.md`, "What the delivery reports add". The live check is wf-pwgl.
- The report-path dropper is done: `insider.ReportDropper`, run by `sim/scenarios/delivery_rank_shadow.py` as the arms `drops reports` and `waits, …` (with `--late`, to 240 s). On random fields it makes honest hops look bad (four such radios raise what a report-based rule would move from 2.3% to 8.2% of packets), and in the worst arm that would cost half a point of delivery on average (four that wait and drop 25%: -0.5 [-1.0, 0.0]). Radios that drop 3 of every 8 frames by number cost the rule 0.4 points with one captured and nothing measurable with four; at 4 of every 8 the rule gains (+0.7 and +2.2).
- Still to do, and why this stays open: §7.4 also asks for that dropper on an asymmetric layout, where the reports' way back crosses it and the data does not, and for how often it then raises a false alarm against the honest forward hop. The random fields give the share of packets a rule would move, not that. All the insiders §7.4 lists exist, so wf-l9q7 no longer waits for this bean.
- The red-team battery (wf-l9q7) now has a layout where the reports come back through the dropper and the data does not (`_report_path_run` in `sim/scenarios/red_team.py`): four radios, perfect wires. The honest hop is falsely blamed 7.2 s after the reports stop. How often that happens on lossy or larger fields is still to be measured here.
- The lossy half is measured: `sim/scenarios/report_path_blame.py` runs the
  red-team layout with 0 to 20% loss on every link and an honest control, 20
  seeds on two OGM-schedule draws under both timings. The dropper has the
  honest hop blamed in every asymmetric run at every loss, 6.5 to 7.2 s after
  it starts up to 10%; loss alone does it in 17 of 158 runs at 5-10%, later
  (medians 21 to 24 s), and in all at 20%. The false alarm moves little data:
  at 5-10% loss the dropper carries 2-7% of the flow after the onset, where
  loss alone sends 1-2% through it, and the data keeps arriving. That is a
  much weaker form of design 71 §5's chosen flow, which the battery already
  has (`attack_insider_takes_a_chosen_flow`, wf-c8vn, where the relay sends a
  large share of the flow), so no battery case is proposed for it. On perfect
  wires the red-team case's data left `good` in 3 of 80 runs (arrival timing,
  at most 3% of the time), which does not change its verdict. Still to do: a
  larger field, where the data's way and the way back share hops and other
  flows cross the dropper.

## Summary of Changes

The last part, a larger field, is `sim/scenarios/report_path_fields.py`
(pinned by `sim/tests/test_report_path_fields.py`): `delivery_rank_shadow.py`'s
random fields with one and four `ReportDropper`s against an honest control,
each flow classed at the onset by where the captured relays sit on its two
ways. Over seeds 0-19 on three OGM-schedule draws, the honest first hop of a
flow whose reports alone cross a dropper is blamed in 16 of 50 and 25 of 72
such flows (tick, paired against the control) and 6 of 57 and 9 of 58
(arrival), against every run on `report_path_blame.py`'s four radios. Two
hypotheses fit why the rest are not blamed, and are not separated: their
reports cross the dropper only about half the time (the blamed flows' three
quarters), and their data moves onto a captured relay, which then passes their
reports. The blamed flows send 0.05 to 0.07 more of their data through a
captured relay than the same flows in the honest control in three cells and
0.07 less in the fourth (6 to 25 flows a cell, too few to call), with delivery
within 0.02, so no red-team case is proposed.
