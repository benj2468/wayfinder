---
# wf-r3gp
title: 'fix(sim): a mesh scattered by a jammer on every channel misses the 55 s design 53 measured in 3 or 4 fields of 40'
status: completed
type: bug
priority: low
tags:
    - area::sim
    - area::routing
created_at: 2026-12-24T17:55:00Z
updated_at: 2026-12-24T17:55:00Z
---

🤖 **ml-engineer** (Claude project thread): found while re-measuring `sim/scenarios/anti_jam_sweep.py` for wf-zywu. Attack `full-band`, response `together`, seeds 100-139:

| router | OGM schedule | whole again within 55 s | median | slowest within 55 s |
| --- | --- | --- | --- | --- |
| when design 53 was measured | fixed MACs | 40 of 40 | 11.8 s | 54.5 s |
| 2026-12-24 | fixed MACs | 36 of 40 (not 116, 124, 138, 139) | not recorded | 49.0 s |
| 2026-12-24 | `--mac-offset 0` | 37 of 40 | 16.0 s | 47.0 s |
| 2026-12-24 | `--mac-offset 1000` | 37 of 40 | 11.0 s | 53.5 s |

With `--end-s 260` all 40 regroup on both drawn schedules, the slowest 68 s and 95 s after the jamming stops.

**Ruled out:** the drawn OGM schedules (the fixed MACs fall short too), and a mesh that never regroups (none did in the longer runs).

**Not known:** which change did it, or whether it is a real slowdown. The old slowest field took 54.5 s of the 55 s allowed, so a small shift is enough to push fields past the end. The other attacks still end with all 40 fields whole.

**Next:** bisect from the commit that added `anti_jam_sweep.py` on seeds 116, 124, 138 and 139 with the fixed MACs, `--end-s 260`, comparing times rather than the count. PR #509 (a random wait before answering an OGM) changed OGM timing in that window and is worth trying first; that is a guess.

🤖 **ml-engineer**: measured on 100 fields instead of 40 (seeds 100 to 199, fixed MACs, `--end-s 260`), each version with its own simulator and router. Differences are paired by field, with 95% intervals.

| version | mean | median | over 55 s | against 973d878a |
| --- | --- | --- | --- | --- |
| 973d878a (#466, what design 53's 40 of 40 was measured on) | 18.5 s | 16.5 s | 3 | |
| c062145e (just before #509) | 19.0 s | 17.0 s | 6 | +0.5 ±4.4 s |
| 1ce8e875 (after #509, #502 and #514) | 23.6 s | 17.5 s | 10 | +5.0 ±4.7 s |
| a03a72d2 (#542) | 22.6 s | 17.5 s | 7 | +4.0 ±4.9 s |
| 05602d02 (#563, `main`) | 24.7 s | 16.5 s | 16 | +6.2 ±5.3 s |

**So the slowdown is real but small, and only in the tail.** The usual field takes as long as it did. Forty fields were too few to see that: on seeds 100 to 139, 973d878a has none over 55 s, and on 140 to 199 it has three.

**Which change:** most likely one between c062145e and 1ce8e875, which holds #509, #502 and #514. Telling those three apart needs far more than 100 fields each, since the interval is as wide as the effect. #509 stays a guess.

**Ruled out:**
- Radios sending less after the jamming: 13.1 frames a second each in the 30 s after it, on 973d878a and on `main` alike (24 fields).
- Radios with poor links: in the 16 slow fields on `main`, nearly every radio left behind has a neighbour it hears at 0.96 or better.

**What the slow fields have in common** (traced on `main`): 55 s after the jamming, 15 of the 16 are missing one to four radios, and all but one of those had by then settled at least twice, most of them four times or more, on a channel the mesh is not on. A searching radio settles wherever it hears any frame, a passing scout's or another searcher's included, and then stays `settle_s` (5 s) before it looks again. That is design 53's rule, not the router's. That it causes the delay is likely but not tested.

On `main`, seed 191 needs 180 s, longer than the 95 s design 53 quotes as the slowest.

**If somebody takes this up:** try ending a search only on an answer to the radio's own question, rather than on any frame. Judge it on 100 fields or more.

Lowered to low: it needs a jammer on all sixteen channels, the usual field is no slower, and every field does regroup.

## Summary of Changes

**No slowdown: the growing tail above belongs to the fixed MACs' one OGM schedule, and 40 of 40 was too small a sample.** The table above and an earlier one of 40 fields on drawn schedules disagreed, so the same 100 fields were run at both ends of the range on two new drawn schedules (`mac_seed` = seed + 20000 and + 30000), each version with its own simulator and router, to 115 s after the jamming stops:

| OGM schedules | version | over 55 s | mean | median |
| --- | --- | --- | --- | --- |
| +20000 | 973d878a | 3 of 100 | 18.8 s | 17.0 s |
| | 05602d02 | 5 of 100 | 21.0 s | 18.8 s |
| +30000 | 973d878a | 11 of 100 | 24.2 s | 19.0 s |
| | 05602d02 | 5 of 100 | 20.9 s | 17.8 s |
| both | 973d878a | 14 of 200 | 21.5 s | 18.0 s |
| | 05602d02 | 10 of 200 | 21.0 s | 18.3 s |

05602d02 minus 973d878a, paired, with 95% intervals from resampling fields: -2 points over 55 s (-7 to +3), -0.5 s in the mean (-3.8 to +2.6). That excludes the +13 points and +6.2 s of the fixed-MAC table. A change of up to about 3 points or 3 s is not excluded. The schedule alone moves the old version's count from 3 to 11, which is why one schedule cannot compare two versions, however many fields it has. The same scripts give the old version 40 of 40 on the fixed MACs, median 11.8 s, slowest 54.5 s, as in the first table.

The earlier runs on drawn schedules, fields 100 to 139, agree:

| OGM schedules | version | whole within 55 s | median |
| --- | --- | --- | --- |
| three draws | 973d878a | 113 of 120 | 13.3 s |
| | 314280f8 | 115 of 120 | 16.5 s |
| two draws | `main` with #563 | 72 of 80 | 19.0 s and 13.5 s |

So there is no change to look for between c062145e and 1ce8e875.

- What is left is the rule's own tail, which both versions have: **wf-7bj6**, with the cause and the change to try from above.
- `sim/scenarios/anti_jam_sweep.py` compared epochs, not channels, so radios a whole plan apart (epochs 0 and 16) counted as split. `homes()`, called from `run_field`'s sampler, compares channels. It changes no published figure: no sample differed in 240 runs of the three rows whose count is below 40.
- The docstring and design 53 §2 carry the corrected figures.
