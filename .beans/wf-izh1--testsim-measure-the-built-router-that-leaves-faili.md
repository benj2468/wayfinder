---
# wf-izh1
title: 'test(sim): measure the built router that leaves failing next hops'
status: todo
type: task
priority: normal
tags:
    - area::sim
    - area::ml
    - type::security
created_at: 2026-12-29T23:12:16Z
updated_at: 2026-12-29T23:12:16Z
parent: wf-7m5g
---

🤖 **routing-engineer**: `wf-mg58` built design 71 (`docs/design/implemented/71-route-around-failing-hops.md`). Its §4 and §5 were measured on a prototype. `wf-an5z` closes on the result of this.

The random fields alone are not enough: they showed neither problem the reviews of the design found. The run must include:

- the fields of design 71 §4, to 240 s
- the shared relay: three to six senders behind one relay, with reports lost and with a relay that loses 60% by chance. Count radio sends per packet and loops
- the waiting dropper, which passes reports only after it has carried 40 frames, and drops 25%
- the dropper that loses 3, and 4, of every 8 frames by number

`sim/scenarios/delivery_rank_shadow.py` and `delivery_reports.py` quote figures from routers that did not act on reports. Measure those again too, or say which router they are from.

**Measured so far** (`delivery_rank_shadow.py`'s fields, 25 to 89 s, seeds 0-19 on one OGM schedule): delivery from 70.2% to 74.2% with one captured relay that drops data, and from 36.0% to 43.4% with four. The honest arms are within noise.

The ml-engineer has offered to add the missing arms to `sim/` (#621).
