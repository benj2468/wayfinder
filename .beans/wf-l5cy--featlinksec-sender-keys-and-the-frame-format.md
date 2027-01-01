---
# wf-l5cy
title: 'feat(linksec): sender keys, their exchange and the frame format'
status: in-progress
type: feature
priority: high
tags:
    - effort::L
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T15:03:26Z
parent: wf-w1rg
---

🤖 Design 27 §4.2 to §4.7 as changed by design 70 §3.3. The new `no_std` crate `libs/wayfinder-linksec`: seal and open a frame, the replay window, and the one-hop key exchange. No pre-shared keys. A certified neighbour's key is requested on the first unknown frame, within the budget in §3.3.

Done when design 27 §11's tests for the crate pass, as design 70 §3.3 changes them, the real exchange sizes are pinned by a test and fit BLE's 270 bytes, and both parsers have fuzz targets.
