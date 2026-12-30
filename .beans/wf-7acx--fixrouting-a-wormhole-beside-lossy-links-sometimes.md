---
# wf-7acx
title: 'fix(routing): a wormhole beside lossy links sometimes keeps the route too long'
status: todo
type: bug
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-27T14:41:00Z
updated_at: 2026-12-27T14:41:00Z
---

Part of what design 36 leaves open. A wormhole that carries no data is caught by the delivery check, but where every honest link loses 20% of its frames it sometimes holds the route for longer than the red-team battery allows (12% of the time, and 85% of the delivery without a tunnel).

**What is lost:** 6 runs of 60 miss the limit, seeds 5 and 9 among 0-9. The tunnel holds the route 7% of the time on average and 19% at worst. Where a second member hears it, 32% is delivered, against 40% without a tunnel. At adverts up to 32 s apart that second member raises its share from 11.6% to 15.0% of the time (design 36 §11.3).

**Why:** `BatmanEngine::select_path` (`libs/batman/src/engine.rs`) leaves a refused next hop only for an offer of the newest number, because an older one can close a loop between nodes that share a relay (wf-lnfr). Beside lossy links the honest advert of that number is often lost, so the node probably stays on the tunnel for another round. That is from reading, not traced.

**Tried:** also accepting an older number that beats what the node advertised brings the loop back (routing-engineer, #596). A mark on the wire for a route given up (wf-rjwp) may let the node accept older offers safely. Not tested.

**Measured again** with an advert schedule drawn for each seed (wf-chj7): 5 runs of 60 miss the limit, only seed 6 among 0-9. The tunnel holds the route 7% of the time on average and 13% at worst.

**Check a fix over 60 seeds, not ten.** Seed 6 misses by half a point of delivery (32.6%, limit 33.0%), so an unrelated change could turn the case HELD with the fault still there.

**Test:** `attack_wormhole_beside_lossy_links` in `sim/scenarios/red_team.py`, now GAP over ten seeds. It should turn HELD with its limits unchanged.
