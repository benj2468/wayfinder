---
# wf-7acx
title: 'fix(routing): a wormhole beside lossy links sometimes keeps the route too long'
status: todo
type: bug
priority: normal
tags:
    - agent::routing
created_at: 2026-12-27T14:41:00Z
updated_at: 2027-01-01T00:54:38Z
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


## Traced (2027-01-01, main at cbe882ea, after design 73 step 1)

**Measured again** with #704 merged, fresh wayfinder_py, seeds 0-59: 2 runs of 60
miss the limit, seeds 1 (held 13.2%) and 33 (12.8%). The tunnel holds the route
6.7% of the time on average, delivery 37.7% against 40.0% without it. Seed 6
now passes.

**The "Why" above is not what happens.** Neither miss is `select_path`'s bound
on a refused next hop. In both, `field` has no honest offer it can use, and the
cause is two steps:

1. **The honest path goes quiet.** `hq` spreads its numbers over its two radios,
   so only about a third of them reach `r1`, and each must then cross three more
   links that lose 20%. Seed 1: `r1` re-floods 163, 168 and 169 (`hq` hears all
   three) and `r2` loses all three, so `field` hears nothing from `r3` for 11 s
   and purges the path at 122 s. Seed 33: `r3`'s path is 4.5 s late at 81 s and
   `field` moves to the tunnel, which has not yet been caught again.
2. **The relays then follow `field`'s mark into the tunnel.** Once `field`
   refuses `hq`, it re-floods `hq`'s numbers marked as given up (`0xb2` in seed 1,
   `0xa9` in seed 33), and the tunnel delivers them on time. `r3`'s path through
   `r2` is in good order but late next to them. `rank` puts a late path in tier 0
   and a mark that `may_follow` allows in tier 2, so `r3` takes `field` as its
   next hop (seed 1, 133-138 s; seed 33, 93-98 s). Its re-floods then name
   `field` as the next hop, at TQ 0, and `field` can use none of them. `r2` does
   the same in seed 33 (94-97 s). It ends only when one number crosses the whole
   honest chain in order: the stretches are 17 s (122-139 s) and 22.5 s
   (80.75-103.25 s). Each is about half the run's hold.

**Tried:** ranking a late path in good order above a followable mark wherever
no path to the destination is refused (tier 3, between good order and the mark).
3 of 60 miss (seeds 8, 18, 48), and the mean hold stays at 6.7%. It does not
help, and it would be a change to design 73 §3.3 anyway.

**What is left:** the miss rate is 2 to 3 in 60 on either rule, and seeds that
miss are within 1.6 points of the limit. A fix would have to make a lossy honest
path outlast the tunnel's on-time copies, which is a question of how long a late
path counts against one the mesh has marked (designs 34, 62 and 73 together).
That needs a design, not a bug fix. The trace scripts (a frame hook per relay,
and each relay's table every 0.25 s) are short and were not kept in the tree.
