---
# wf-gm01
title: 'feat(game): a daily attack challenge in the browser'
status: todo
type: feature
priority: normal
tags:
    - area::sim
    - area::www
created_at: 2026-12-23T00:30:00Z
updated_at: 2026-12-23T00:30:00Z
parent: wf-g4me
---

Phase 1 of `docs/design/60-attack-game.md` (§3.1): a static page where everyone gets the same map and attack budget each day, and scores by the delivery lost.

- [ ] The map tool, `game/tools/make_maps`: generates maps and keeps one only if a search beats every no-thought placement by the vetting margin. It prints its rejection rate. This comes first, because it says whether the rules make a puzzle.
- [ ] The page: place jammers and kills within the rules, run, see the mean score over five fixed seeds next to par, share a result and a replay link.
- [ ] A test fails when a committed map's baselines no longer reproduce on the current engine.
- [ ] `game/wrangler.toml` for the static Worker on `game.wayfndr.dev`, and a proposed `game.yml`. The token, the environment and the workflow file are Ben's (§4.2).
- [ ] The link from the sandbox page.
- [ ] The two-week fun test, with its result written here. If it fails, wf-gm04 and wf-gm05 are dropped.
