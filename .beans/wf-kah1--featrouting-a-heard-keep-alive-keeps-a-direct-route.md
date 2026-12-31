---
# wf-kah1
title: 'feat(routing): keep a direct route while its neighbour''s keep-alives are heard'
status: draft
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-23T16:40:00Z
updated_at: 2026-12-31T13:54:00Z
---

🤖 **routing-engineer**: design 62's Part B, **not built**: it failed the test design 62's decision 3 set for it (§4, §6.4). Back in `draft` for Ben.

Today a direct route is dropped when its OGMs are lost, even while the neighbour's keep-alives arrive.

**What it would buy** (simulator, two nodes, 5 s keep-alives, 400 seeds): new links that lose their route fall from 5.8% to 0.8% at 35% loss and from 15.8% to 5.5% at 50%, against Part A alone (38.2% and 44.0% on `main`).

**What it costs:** on `mobility_sweep`'s still deep fields with 0.5 s keep-alives, working routes against Part A, paired by field: −0.38 ±0.30 points on the fresh seeds 200–399 with the relearning rule (the test required the interval to stay above −0.5), and −0.29 ±0.22 over seeds 0–399. Without relearning, −0.39 ±0.19 over 0–399. The lost pairs become `weak_link`. Holding the path only as a last resort gives identical results, so the held path is not outranking a better path in the table.

**Open question for a new proposal.** One hypothesis, not measured: the drop is what repairs those routes, since losing a route resets this node's Trickle timer (design 33) and the fresh round lets a relay's path be learned. A variant to try first: hold the route, but still reset the timer when the path passes `drop`. Accept it only if it keeps most of the gain above and does not fall below Part A on §6.4's 400 still deep fields (paired interval including zero or above). Prototypes: `docs/design/62-prototype/` in commits 0273d3f2 and e524075b of PR #519.
