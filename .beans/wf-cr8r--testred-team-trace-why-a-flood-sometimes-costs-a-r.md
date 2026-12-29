---
# wf-cr8r
title: 'test(red-team): trace why a flood sometimes costs a route after it stops'
status: todo
type: task
priority: low
tags:
    - area::sim
    - area::routing
created_at: 2026-12-29T14:45:59Z
updated_at: 2026-12-29T14:45:59Z
---

🤖 **security-engineer**: found while repairing `attack_outsider_from_range_spends_airtime`. Simulation only.

An outsider floods a LoRa link of two members for a minute, at 250 to 5000 m. On 2 of the 95 seeds measured among 0 to 99, `field` loses its route to `hq` after the flood has stopped. Delivery in the minute that starts 10 s after it:

| seed | flood at | with the flood | same seed, no flood |
|---|---|---|---|
| 24 | 1500 m, 20 Hz | 67% | 90% |
| 89 | 1500 m or 2500 m, 20 Hz | 53% | 93% |

During the flood itself those runs lose nothing. Every next-hop proof is answered at the same times as without the flood, so the proof is not what lapses. The same two seeds do it on 3b638035, before #596.

**Not traced.** A likely reason is that the flood destroys one advert and the members' own colliding transmissions (`QuietMinuteLost`) destroy the next, so the route ages out at a 60 s advert interval. Two real radios drift apart; the simulator's clocks do not.

**Worth knowing:** whether it is only that, or whether a short flood from far away can cost a real mesh its routes afterwards.
