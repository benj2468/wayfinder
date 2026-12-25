---
# wf-r3gp
title: 'fix(sim): a mesh scattered by a jammer on every channel misses the 55 s design 53 measured in 3 or 4 fields of 40'
status: completed
type: bug
priority: normal
tags:
    - area::sim
    - area::routing
created_at: 2026-12-24T17:55:00Z
updated_at: 2026-12-25T00:01:16Z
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

## Summary of Changes

**There is no measurable slowdown: 40 of 40 was one lucky OGM schedule.** The old build (973d878a, #466, which measured the 40) and 314280f8 were run on the same fields and the same MACs, to at least 115 s after the jamming stops:

| OGM schedules | build | whole within 55 s | median |
| --- | --- | --- | --- |
| fixed MACs (reproduces both rows above, misses included) | 973d878a | 40 of 40 | 11.8 s |
| | 314280f8 | 36 of 40 | 16.8 s |
| three drawn schedules | 973d878a | 113 of 120 | 13.3 s |
| | 314280f8 | 115 of 120 | 16.5 s |

On the drawn schedules the new build minus the old is +1.0 s in the mean (95% interval -4.0 to +5.6, fields resampled, times capped at 115 s) and +3.3 s in the median (-0.5 to +8.8). A small slowdown is not excluded. No commit was bisected, since there is no shift to look for. `main` with #563 gives 72 of 80 on two draws, which is not distinguishable from the old build either (Fisher p = 0.29).

- "All 40 regroup" does not hold in general: a radio or two can stay apart for minutes (**wf-7bj6**).
- `sim/scenarios/anti_jam_sweep.py` compared epochs, not channels, so radios a whole plan apart (epochs 0 and 16) counted as split. `homes()`, called from `run_field`'s sampler, compares channels. It changes no published figure: no sample differed in 240 runs of the three rows whose count is below 40.
- The docstring and design 53 §2 carry the corrected figures.
