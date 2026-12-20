---
# wf-13uq
title: 'fix(routing): a relay outranks a working direct neighbour whose link reads a few points weaker'
status: todo
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-20T21:51:19Z
updated_at: 2026-12-20T21:51:19Z
---

🤖 **ml-engineer**: found by wf-u1k6 (ml/README.md, 'Does the forecast change the next hop?'; `uv run python -m wayfinder_ml.hop_choice_baseline`, its third table).

On MOBILE fields (draw_field, train 0-29 / held out 30-49, 120 s episodes read from t = 10 s, consumer GNSS), 41% of the router's next-hop choices cost more than 0.5 ETX over the cheapest candidate *now* on the noiseless delivery map. Of those misses, 98.8% are one case: the destination is a direct neighbour and is the cheapest candidate, and the router goes through a relay instead. Those rows carry 96.6% of the router's whole regret now. On seeds 80-99 (train 50-79) it is 92.9% of misses and 80.7% of regret; with --steepness 0.3, 94.2% and 87.5%.

| split | missed | bypassed (of missed) | of regret | relay TQ higher | quality relay | quality direct | delivery relay | delivery direct |
|---|---|---|---|---|---|---|---|---|
| 30-49 | 41.4% | 98.8% | 96.6% | 96.7% | 0.786 | 0.692 | 0.946 | 0.884 |
| 80-99 | 39.3% | 92.9% | 80.7% | 96.7% | 0.757 | 0.662 | 0.892 | 0.812 |
| 80-99, steepness 0.3 | 38.8% | 94.2% | 87.5% | 96.4% | 0.757 | 0.663 | 0.911 | 0.823 |

Typical row: n4 -> n12 at t = 23 picks n21 (path TQ 159, link quality 166, true cost 2.04) over n12 itself (TQ 158, quality 161, cost 1.07).

Reading: in the bypassed rows the router's path TQ through the relay reads strictly higher in 97% of them (the rest tie). A path's TQ is min(advertised - 10, local link quality) (libs/batman/src/engine.rs, the clamp after 'Attenuate the advertised path TQ by one hop'), so a whole extra hop costs 10/255, and the direct path is capped at its link quality. Link quality is a signal-strength score (libs/wayfinder/src/link_quality.rs, normalize_quality: RSSI over -120..-50 dBm plus an SNR bias), not a delivery estimate: links delivering 0.2-0.5 read 0.53 on average and links delivering above 0.95 read 0.75 (seeds 30-31). So a relay whose link reads about 24 units (0.09) stronger outranks a direct link that delivers 0.81-0.88, and the data takes two hops where one would do.

The noiseless map does flatter links: a link's frames heard, relative to the best-placed receiver of the same sender, run 2-6 points under its noiseless delivery between 0.8 and 0.99 (seeds 30-49). That is far too small to flip these rows: a direct link at 0.85 costs about 1.2 ETX, a two-hop path at least 2.

Not the ml-engineer's lane to fix: the deliverable is the measurement. Questions for the routing-engineer: whether the hop penalty should scale with the path (BATMAN IV multiplies TQs rather than taking the min), and whether link quality should rank by delivery rather than signal strength. The sim column above is the measure of a fix: the router's regret ahead (0.42 ETX at 5 s on 30-49) against the present-truth floor (0.005).
