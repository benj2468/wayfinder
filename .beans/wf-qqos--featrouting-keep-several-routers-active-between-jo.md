---
# wf-qqos
title: 'chore(routing): check whether babeld suits many spread-out gateways'
status: draft
type: task
priority: low
tags:
    - agent::routing
    - effort::M
created_at: 2026-12-25T19:12:41Z
updated_at: 2026-12-31T13:54:00Z
---

🤖 Follow-up to design 65 (§7.2). Not started, and not to be started without Ben's word.

## Decision

Ben, 2026-12-26: "I think we'd be better of just focusing wayfinder on the L2 side, and let other L3 protocols, like keepalived exist. If we're going to offer a full suite of networking things, prefer open source for things other than our core L2 distributed switch. If possible..."

So **choosing between gateways and failing over is not a Wayfinder feature.** Design 67, which proposed one, was closed without merging (#587). Boards are not routers either (Ben, 2026-12-25: "let's stick to Linux nodes being gateways here").

## What the simulation showed

20 gateways about 3 km apart between a radio mesh and an acoustic one, 12 nodes under water sending readings to a base, 8 seeds. VRRP was modelled from its standard, not run as `keepalived`.

| readings that arrive | one active gateway (VRRP) | all live, each node picks its best |
|---|---|---|
| normally | 52% | 92.5% |
| after the busiest gateway dies | 50% | 83% (91% if other gateways announce the death) |
| after the radio network splits in two | 39% | not run (82% with such announcements and gateways handing packets to each other) |

With one active gateway most nodes send a long way across the slow mesh to reach it. For two or three gateways side by side on fast links, `keepalived` stays the advice (design 65).

The runs, the prototype and the design text: `design-67/` on the branch `claude/project-thread-9jda7c` (`4935bad4`), and #587.

## The open question

Does an existing tool, such as `babeld`, let many spread-out Linux gateways all carry traffic, and what do its messages cost in airtime on a slow link? Wayfinder itself would not change.

To measure, if this is taken up: the scene above, delivery normally and after a gateway dies, and the share of time the slow channel is busy with no traffic (31% with adverts alone).
