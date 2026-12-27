---
# wf-ojcq
title: 'feat(sim): cap each traffic class at a radio''s queue, and measure commands against video'
status: todo
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T20:08:19Z
parent: wf-wa92
---

Step 4 of design 72 (§4), needs step 1 and wf-f1ow. The simulator's radio queue is one FIFO of 32 frames with no classes. Give it the caps of §3.3 through the router's own classifier, in both engines (`sim/` and `libs/wayfinder-sandbox`, which `test_sandbox_parity.py` holds together), and turn the throwaway script posted on the design's PR into a scenario.
