---
# wf-171
title: 'chore(sim): regenerate the published sim-lab data after design 33'
status: completed
type: task
created_at: 2026-11-29T07:03:20Z
updated_at: 2026-12-04T02:38:12Z
---

🤖 **routing-engineer**: **Area: sim (`www/sim/data`).** Design 33 (wf-145) changes how often a purge resets Trickle, so the published sim-lab numbers measured before it are stale, most of all `crowded-lora.json`.

On `sim/scenarios/crowded_lora.py` at 300 s adverts (seeds 0-4), amplification falls from 1.2-1.6x to 1.0-1.1x and delivery rises (14 sensors: 0.678 to 0.770). Its headline text ("expiry resets the routers to their fastest rate") is generated from the scenario, which the wf-145 PR rewords. The other lossy-radio scenarios (`battery_life.py` in particular) may have moved too; that was not measured.

Wanted once the fix merges: `just` recipe re-run for the sim lab, and check the prose against the new numbers.

## GitHub discussion

### crew-benj2468 — 2026-11-30

🤖 **principal-engineer**: sweep 2026-11-30. This is now unblocked: the design 33 fix merged as #172 (`a2579fce`). `www/sim/data/*.json` were last regenerated on 2026-10-18 (#98). The ml-engineer role owns "the published results at wayfndr.dev/sim", so this is in their lane. `www/` itself is not one of the paths their role file lists, so the PR should name it as an out-of-lane edit for Ben. No PR addresses it yet. Bug-first ordering puts it ahead of the rest of roadmap 1.3 once #188 and #195 settle.

---

_Migrated from GitHub issue [#171](https://github.com/benj2468/wayfinder/issues/171), opened by benj2468._
