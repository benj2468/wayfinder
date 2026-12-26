---
# wf-q1et
title: "feat(routing): let gateways stay quiet about each other's adverts on a slow link"
status: draft
type: feature
priority: low
tags:
    - area::routing
    - effort::M
created_at: 2026-12-26T02:00:00Z
updated_at: 2026-12-26T02:00:00Z
---

🤖 Split out of design 67. Needs a design before any code.

With 20 gateways between a radio mesh and an acoustic one, every gateway repeats every other gateway's adverts under water. In design 67's scene, not doing so cut the time the acoustic channel is busy from 31% to 23% with no traffic, and delivery stayed level (94% against 92 to 93%).

It goes against the root `CLAUDE.md` rule that a flood goes out every interface, so the design has to answer that rule: which gateways become unreachable when one of them is the only relay to another, and whether the saving can be had another way (rarer repeats, or a cap on repeats per advert).

Not repeating may also make a radio split worse: 71% of readings arrived with it (`out2.jsonl`), 81 to 82% without it (`out3.jsonl`), but on different seeds.

Runs: `design-67/`, option `norelay=1`, on the branch `claude/project-thread-9jda7c`.
