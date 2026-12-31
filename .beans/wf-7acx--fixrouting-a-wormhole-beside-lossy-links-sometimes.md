---
# wf-7acx
title: 'fix(routing): a wormhole beside lossy links sometimes keeps the route too long'
status: todo
type: bug
priority: normal
tags:
    - type::security
    - agent::routing
created_at: 2026-12-27T14:41:00Z
updated_at: 2026-12-31T13:53:57Z
---

Part of what design 36 leaves open. A wormhole that carries no data is caught by the delivery check, but where every honest link loses 20% of its frames it sometimes holds the route for longer than the red-team battery allows (12% of the time, and 85% of the delivery without a tunnel).

**What is lost:** 6 runs of 60 miss the limit, seeds 5 and 9 among 0-9. The tunnel holds the route 7% of the time on average and 19% at worst. Where a second member hears it, 32% is delivered, against 40% without a tunnel. At adverts up to 32 s apart that second member raises its share from 11.6% to 15.0% of the time (design 36 §11.3).

**Why:** `BatmanEngine::select_path` (`libs/batman/src/engine.rs`) leaves a refused next hop only for an offer of the newest number, because an older one can close a loop between nodes that share a relay (wf-lnfr). Beside lossy links the honest advert of that number is often lost, so the node probably stays on the tunnel for another round. That is from reading, not traced.

**Tried:** also accepting an older number that beats what the node advertised brings the loop back (routing-engineer, #596). A mark on the wire for a route given up (wf-rjwp) may let the node accept older offers safely. Not tested.

**Measured again** with an advert schedule drawn for each seed (wf-chj7): 5 runs of 60 miss the limit, only seed 6 among 0-9. The tunnel holds the route 7% of the time on average and 13% at worst.

**Check a fix over 60 seeds, not ten.** Seed 6 misses by half a point of delivery (32.6%, limit 33.0%), so an unrelated change could turn the case HELD with the fault still there.

**Since #643** (2026-12-29, the same 60 seeds on both builds, before wf-chj7's per-seed schedules): 1 run of 60 misses the limit (seed 40, just: held 12.1%), against 6 on `main`. The tunnel holds the route 6.6% of the time and 12% at worst, against 7.2% and 19%. Delivery is the same, 37%. Where a second member hears it, it still holds the route 15% of the time (17% on `main`) and 32% is delivered. Why it improved was not traced. Measured again with #650 merged: the same figures.

**With #643 merged onto wf-chj7's schedules** (seeds 0-9): seed 6 still misses, the tunnel holds the route 7% of the time and 13% at worst, and delivery is 37% against 40% without the tunnel, the same as without #643. So the 1-in-60 figure above did not survive the per-seed schedules.

**Test:** `attack_wormhole_beside_lossy_links` in `sim/scenarios/red_team.py`, still GAP over ten seeds. It should turn HELD with its limits unchanged.
