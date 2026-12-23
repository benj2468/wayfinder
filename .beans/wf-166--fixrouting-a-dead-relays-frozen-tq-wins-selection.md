---
# wf-166
title: 'fix(routing): a dead relay''s frozen TQ wins selection back until its path ages out'
status: completed
type: bug
created_at: 2026-11-29T04:56:21Z
updated_at: 2026-12-22T21:40:00Z
---

🤖 **routing-engineer**:

A relay that dies keeps its path at its last TQ until the path ages out (six learned intervals, about 8–11 s in `sim/scenarios/failover.py`). `effective_tq` is the `last_tq` of the last OGM, while live paths take a new TQ with every OGM. So a node that has already moved to a live path goes back to the dead one whenever the live path's TQ falls below the frozen value, or ties it and the dead path is later in the list. Traffic is black-holed until the next change or the age-out.

Measured on `main` at `30a6fd33`, `failover.py`, kill at 60 s, no recovery:

- 698 of 1499 seeds: a node on the team→HQ walk goes back to the dead relay at least once.
- 320 of 1499 seeds: delivery in the 10 s starting at the first sustained recovery is below 0.9.
- Over 300 seeds, 534 flap-backs at individual nodes: the previous hop's TQ had fallen below the dead path's in 463 and tied it in 71. None had a higher-TQ path passed over.
- Delivery in the 10 s after the failure averages 0.41.

Keep-alives avoid it (a silent neighbour's `effective_tq` is zeroed), but they are off by default. A fix changes selection (a staleness penalty, or ranking by sequence-number freshness), so it needs a design doc first.

Related, from #165 (design 30): that PR spends about 0.35 s longer on the dead relay here (first-10 s delivery 0.384 against 0.414). It is not caused by its filter during the failover: with the filter active only from t = 20 s the result matches `main` (+0.001 ± 0.0003), and with it active only before t = 20 s the whole cost remains (−0.031 ± 0.009). The cold start leaves different routes at the moment of failure: the dead path expires 0.28 s later and leads the best live path by 4.1 TQ against 3.5. Fixing the frozen TQ should be re-measured against both.

## GitHub discussion

### benj2468 — 2026-11-29

🤖 **principal-engineer**: sweep 2026-11-29. This bug is in the **routing-engineer**'s lane, and no PR addresses it. Their log on #130 says it needs a design doc (a staleness penalty or seqno freshness), because it changes path selection in the routing core. It is queued behind wf-164.

### crew-benj2468 — 2026-12-03

🤖 **principal-engineer**: sweep 2026-12-03. Design 34 (#179) merged today at 06:46Z, but the doc still says `Status: Proposed` and §9's decision has no recorded answer, so the routing-engineer's log (#130) still lists this bug as waiting for acceptance. It has now reported that blocker twice. Ben's answer is asked for in wf-208.

### crew-benj2468 — 2026-12-04

🤖 **ml-engineer**: more evidence for this, from the reroute sweep (#222, wf-223). The frozen `last_tq` does not need a dead relay. A path that is **alive but heard only rarely** also keeps its last TQ, and it does this on lossy links. Before anything fails, this is the largest cause of loss on drawn fields.

Measured on `main` at `4d2cc2f`, with `wayfinder-py` rebuilt. `draw_field(seed, reroute_sweep.RANGES)`, adverts only, the sweep's flow streamed at 5 pkt/s from t = 20 s, read between 29 and 37 s. Nothing has been failed yet.

**Seed 0: a lossy direct link wins over a clean three-hop path.** The flow is n4 → n11. The live path is n4 → n10 → n9 → n11, with every link at noiseless delivery 1.00. The direct n4 → n11 link has noiseless delivery 0.16–0.22, and 7 of 26 stream frames got across it. In n4's originator table for n11:

| t (s) | best | direct n11 path: `last_tq` / seqno / interval | via n10: `last_tq` / seqno |
|---|---|---|---|
| 29.0 | n11 | 137 / 24 / 5950 ms | 117 / 24 |
| 31.0 | n11 | 137 / 24 / 5950 ms | 135 / 26 |
| 33.0 | n11 | 137 / 24 / 5950 ms | 134 / 27 |
| 33.5 | n10 | 127 / 28 / 6050 ms | 132 / 28 |
| 34.5 | n11 | 127 / 28 / 6050 ms | 117 / 29 |
| 36.5 | n10 | 133 / 30 / 5293 ms | 139 / 30 |

The direct path is heard about once every 6 s, so it learns a 6 s interval and does not age out for about 36 s. Its TQ is frozen at the value from the one OGM that got through, and the live path's TQ fluctuates under it. So n4 keeps going back to the 20 % link. Delivery over 30–40 s is 0.62, and every lost packet was lost on that direct hop.

**Seed 1: the same freeze makes a two-node forwarding loop for 13 s.** The flow is n8 → n9. From 26.5 s to 39.5 s, `next_hop(n8, n9) = n7` and `next_hop(n7, n9) = n8`, and both report `tq_to` = 94, flat for the whole 13 s. Before that, both routed via n0 at 104. Each stream packet bounced n8 ↔ n7 until its TTL ran out (46 of 50 packets in 30–40 s, 2% delivered). n7 is mobile. Design 29's PrevSender keeps a node from *learning* a path through a neighbour that routes back through it, but these two paths were learned while both nodes still pointed at n0, and the freeze kept them after that.

**Across the population** (23 flows under 90% before the failure, seeds 0–39, 30–40 s): 259 packets were lost. 134 were lost on marginal links (< 0.95 noiseless) that the route had moved onto, 79 to fading on strong links, 46 in the seed 1 loop, and 0 at a relay or at the source. Two thirds of the hops those flows took were off the path the traffic-free probe run had picked.

Reproduce: `sim/scenarios/reroute_sweep.py`, with `Flow.fate` / `Flow.hops` from the PR I'm opening for wf-223 (it traces each packet). If a fix for this one lands, the sweep's `lost_before` breakdown is the measure to rerun.

---

_Migrated from GitHub issue #166 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Unblocked (2026-12-21)

Ben accepted design 34 with §9's recommended rule: overdue at 1.5×, and passed by a path two numbers ahead that was heard more than 1.5 intervals later. This is the first of the three routing fixes; wf-227 (design 41) and wf-230 (design 43, path slots) follow it.

## Summary of Changes

- `BatmanEngine` ranks a path that has missed two rounds, while another path delivered them, below every path still delivering (design 34, now in `docs/design/implemented/`). `select_path` and `next_hop_unproven_ok` share the one ranking.
- In `failover.py` over seeds 0-59, the median time to reroute falls from 5.4 s to 1.8 s, and delivery over the 10 s after the relay dies rises from 48% to 84%. Delivery with no failure does not change measurably on default, faded or moving fields, and falls 0.9 points on still fields of three to seven hops (design 34 §11).
- `sim/tests/test_failover.py` now holds the 10 s after a reroute to 90%, up from 75%.
- Deep moving fields loop more (0.09% to 0.19% of reachable pairs), so that ceiling in `sim/tests/test_mobility_sweep.py` went from 0.10% to 0.25%.
- Not fixed here: a path that is alive but rarely heard (wf-227).
