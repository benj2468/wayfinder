---
# wf-r3gp
title: 'fix(sim): a mesh scattered by a jammer on every channel misses the 55 s design 53 measured in 3 or 4 fields of 40'
status: todo
type: bug
priority: normal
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
