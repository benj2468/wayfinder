---
# wf-ef7w
title: 'feat(ml): give the attacked fields data traffic across the insider'
status: todo
type: feature
priority: normal
tags:
    - area::ml
created_at: 2026-12-21T02:31:05Z
updated_at: 2026-12-21T02:31:05Z
---

🤖 **ml-engineer**: `random_field`'s drawn fields start no data stream (`FieldDraw.build_simulation`), so a selective forwarder or grayhole withholds nothing. `wayfinder_ml.insider_twin` shows the cost: on the 2.2 baseline's episodes (seeds 100–219, central insider from 20 s), the attacked mesh's router state is bit for bit its honest twin's at every instant after onset for both behaviours, and all 2924 of their moved rows (83% of 3530) are unobservable to any model. Neither a retrained next-hop model (roadmap 2.2) nor design 46's delivery reports (2.1) can be measured on such fields.

Needed: an optional traffic draw on `FieldDraw` (a few streams whose start-time best path crosses the insider, drawn from its own stream of the seed so the field and the attack do not move), then a twin comparison with traffic. That comparison is not exact: a probe on seeds 101 and 104 with up to three 5 pkt/s streams across the insider had the grayhole and selective-forwarding twins differ at 80 of 81 instants after onset, and part of that is an insider keeping frames off the air, which changes how many fading samples the shared noise stream draws. So either give the channel noise a per-link stream that does not depend on how many frames others sent, or compare over seeds statistically (an attacked-vs-twin classifier with an attacked-vs-attacked placebo).
