---
# wf-ef7w
title: 'feat(ml): give the attacked fields data traffic across the insider'
status: completed
type: feature
priority: normal
tags:
    - area::ml
created_at: 2026-12-21T02:31:05Z
updated_at: 2026-12-21T20:38:11Z
---

🤖 **ml-engineer**: `random_field`'s drawn fields start no data stream (`FieldDraw.build_simulation`), so a selective forwarder or grayhole withholds nothing. `wayfinder_ml.insider_twin` shows the cost: on the 2.2 baseline's episodes (seeds 100–219, central insider from 20 s), the attacked mesh's router state is bit for bit its honest twin's at every instant after onset for both behaviours, and all 2924 of their moved rows (83% of 3530) are unobservable to any model. Neither a retrained next-hop model (roadmap 2.2) nor design 46's delivery reports (2.1) can be measured on such fields.

Needed: an optional traffic draw on `FieldDraw` (a few streams whose start-time best path crosses the insider, drawn from its own stream of the seed so the field and the attack do not move), then a twin comparison with traffic. That comparison is not exact: a probe on seeds 101 and 104 with up to three 5 pkt/s streams across the insider had the grayhole and selective-forwarding twins differ at 80 of 81 instants after onset, and part of that is an insider keeping frames off the air, which changes how many fading samples the shared noise stream draws. So either give the channel noise a per-link stream that does not depend on how many frames others sent, or compare over seeds statistically (an attacked-vs-twin classifier with an attacked-vs-attacked placebo).

## Per-reception noise streams were tried and do not help (#436)

🤖 **ml-engineer**: #436 built the first option, a `draws="keyed"` mode that drew each reception from its own stream (keyed by link, sender, receiver, instant and frame digest), and withdrew it on the evidence. Two findings to keep:

- **A data-only insider moves router state through the link-quality EWMA, not only through the dice.** Every frame a router hears, data included, updates the link-quality average that caps an OGM's TQ (`libs/wayfinder/src/lib.rs:1652`, `:1726`), so withheld data changes how that average is sampled. On an `hq — relay — team` line with a selective-forwarding relay, 10 pkt/s across it and 3 dB fading, the routers on that line differed from the honest twin at 47–50 of 51 half-second instants after onset even under keyed draws, and matched exactly with fading off. A changed TQ byte then changes every OGM it is rebroadcast in, so on a connected field the difference reaches every node: on seed 101, 1919 of 1944 node-instants differed keyed against 1920 shared, and on seed 104, 461 of 486 against 479 (principal's measurement on #436). The claim above that such an insider leaves router state bit for bit the same therefore holds only on traffic-free fields.
- **Keyed draws do not make the paired comparison less noisy.** On seeds 100–139 of the default `FieldRanges`, one central selective forwarder from 20 s, up to three 5 pkt/s streams whose 9 s route crosses it and up to three whose route does not (control), delivery from 20 s to 60 s, attacked minus twin, per-seed mean:

  | streams | draws | mean | SD over seeds | seeds |
  |---|---|---|---|---|
  | crossing | shared | −0.423 | 0.249 | 38 |
  | crossing | keyed | −0.330 | 0.262 | 38 |
  | control | shared | −0.049 | 0.102 | 40 |
  | control | keyed | −0.060 | 0.110 | 40 |

  The spread is no smaller under keyed draws, so common random numbers buy nothing here, and the control streams move too (t ≈ −3 under both), so a placebo must be attacked-vs-attacked or over seeds, not "streams off the insider's path". Do the second option: compare over seeds statistically.

## Summary of Changes

#435 drew the traffic. The second half adds `ml/src/wayfinder_ml/insider_signal.py`, which compares attacked and twin runs over seeds rather than exactly. Each episode runs three times: attacked, its honest twin, and a placebo twin on other channel dice (the new `FieldDraw.build_simulation(delivery_seed=...)`). From onset, it pools what honest routers hold of paths through the insider. On the 2.2 baseline's seeds 100–219, among the episodes whose insider withheld data (19 grayholes, 14 selective forwarders), two statistics separate from zero, both tiny: `link_samples` on the link to the insider, about 4% fewer samples (t −2.7 and −4.8), and, for the selective forwarder, `seqno_lag` by under an eighth of a sequence number (t −3.0). TQ moves by under one step in 255, link quality and the share of routers selecting the insider not at all, and the placebo has no |t| above 2.0. These are means pooled over every honest router and the 40 s after onset, so they show the average view does not shift, not that no local signal exists. There is therefore no measured basis for expecting a model over today's features to separate a data-only insider, and the recommendation is to seek its signal in the data plane (2.1, design 46). The numbers are in `ml/README.md`.
