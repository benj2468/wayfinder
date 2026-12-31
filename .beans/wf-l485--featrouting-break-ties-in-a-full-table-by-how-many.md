---
# wf-l485
title: 'feat(routing): break ties in a full table by how many neighbours send through us'
status: todo
type: feature
priority: normal
tags:
    - agent::routing
created_at: 2026-12-24T22:25:54Z
updated_at: 2026-12-31T13:53:58Z
---

🤖 **routing-engineer**: from design 63 §4 and decision 4.

A full table drops the row idle longest (#564). When one member sends to every address, all its rows look as fresh as HQ's, and the tie goes to age. With that member next to HQ, 40 radios, 32 slots and 8 seeds, 4 packets/s to each address took others' traffic to HQ from 98.5% to 90.5% (worst seed 79.6%).

Breaking the tie by how many neighbours recently sent through us gave 97.4% (worst 91.6%) and changed nothing in the other cells. Build and commands: `9aa6a52e`, `sim/scenarios/keep_rule.py`, rule `used-senders`. The prototype counts senders over the last three adverts of the originator, in a hash map.

To do:

- [ ] Have the two cells rerun by someone else first (`--traffic hog:4:1`, rules `used` and `used-senders`): one build measured the 7 points, the first build of design 63 saw 1.
- [ ] Find a count that fits one or two bytes a row, and measure the board cost.
- [ ] Failing test first: a busy member's rows do not push out a destination several neighbours use.
