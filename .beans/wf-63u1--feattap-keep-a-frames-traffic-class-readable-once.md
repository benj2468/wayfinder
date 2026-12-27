---
# wf-63u1
title: 'feat(tap): keep a frame''s traffic class readable once it is encrypted'
status: draft
type: feature
priority: normal
tags:
    - area::auth
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-27T20:08:19Z
parent: wf-wa92
---

Step 5 of design 72 (§3.5). Once design 70 seals unicast end to end, a relay can no longer read DSCP. The sender puts an 802.1Q priority tag (VLAN ID 0, 4 bytes) in front of the sealed frame when its class is not normal, and the receiver takes it off. Draft until design 70's step 2 (wf-t4nl) is built.
