---
# wf-7bj6
title: 'fix(sim): after a jammer on every channel a radio or two can stay apart from the mesh for minutes'
status: completed
type: bug
priority: normal
tags:
    - area::sim
created_at: 2026-12-25T00:01:16Z
updated_at: 2026-12-25T21:36:20Z
parent: wf-j4mx
---

🤖 **ml-engineer**: found while answering wf-r3gp. Design 53's rule (`sim/src/wayfinder_sim/agility.py`), attack `full-band`, response `together`.

A few radios end the jamming on another channel than the rest and stay there. Fields of 14 radios or fewer, 14 fields on 20 OGM schedules each, at 314280f8: 27 of 280 runs are not whole 55 s after the jamming stops, and 2 not after 175 s. Followed for longer:

| commit | field | `mac_seed` | what happens |
| --- | --- | --- | --- |
| 314280f8 | 102 | 5102 | two of ten radios settle together on epoch 5, the rest on 0; still apart when the run ends, 615 s after the jamming |
| 314280f8 | 107 | 13107 | one of thirteen radios is alone for 303 s |
| main with #563 | 138 | 138 | one of twelve is alone for 201 s |
| 973d878a | 102 | drawn | three of ten move from epoch 3 to 16 on their own over 300 s, and meet the rest only because 16 is channel 0 again |

Any change to routing moves the OGM timing, so a run repeats only at its commit (102 with 5102 is whole in 19 s on main with #563). For the third row, from `sim/scenarios`:

    uv run python -c 'from anti_jam_sweep import run_field; print(run_field(138, "full-band", "together", end_s=700, mac_seed=138))'

**Likely causes, read from the traces and the code, not tested by changing the rule:**

- A searching radio settles on any router frame it hears (`heard` calls `_settle`), a passing scout's or another searcher's included, and stays `settle_s` (5 s) before it looks again. From wf-r3gp's traces of 16 slow fields: 15 were missing one to four radios after 55 s, and all but one of those radios had settled at least twice on a channel the mesh is not on. It also feeds the next cause, since a stop where nobody answers ends in `_lost`. **Change to try first:** end a search only on an answer to the radio's own question. Another searcher answers questions too (`heard_state`), so that alone does not stop two of them settling together.
- `_base`, the channel a search returns to each round, is meant to be the last one that worked for the mesh. A radio or pair that settles somewhere else and is then lost again overwrites it with that channel (`_lost`, `_poll_leaving`). In the third row the lone radio's `_base` is 4 while the mesh is on 0, 1 and then 3, so it meets the mesh only through the one far channel each round tries.
- Two radios that hear each other end each other's search, and stop scouting `remember_s` (120 s) after they last moved. The mesh stops looking for them too.
- More than `max_jump` (8) epochs apart, two groups that are both `sure` do not follow each other.

**Done when** the sweep's `full-band` row and the 280 small runs regroup without the long tail, and the other attacks' rows have not got worse. Judge it on 100 fields or more and at least two drawn schedules: on one version the count over 55 s was 3 of 100 on one schedule and 11 on another (wf-r3gp). A test at the level of `ChannelAgent`, not of one seeded run, should pin it.

## Summary of Changes

Searchers could settle together on some channel, take each other for the mesh, and stop looking for it. A search now ends only on an answer to the radio's own question. Beside another searcher it ends only on the last channel that worked, which all of them come back to. Searchers mark their answers for that (`ChannelState.searching`). The rule is in `sim/src/wayfinder_sim/agility.py` (`heard`, `heard_state`), and design 53 §4.4 has the reasons.

Ending a search only on an answer, this bean's first suggestion, made it worse alone: 14 of 70 small runs stayed split, against 5.

- The 280 small runs: all whole, 2 after more than 25 s, worst 48.5 s.
- `full-band`, 110 runs on three schedules: 11 stayed split before, none now. Median 18 s before, 7.5 s now.
- The other attacks, 15 fields each: every figure is the same as before.
