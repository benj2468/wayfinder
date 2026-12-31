---
# wf-63u1
title: 'feat(tap): keep a frame''s traffic class readable once it is encrypted'
status: draft
type: feature
priority: normal
tags:
    - agent::security
created_at: 2026-12-27T20:08:19Z
updated_at: 2026-12-31T13:54:00Z
parent: wf-wa92
---

Step 5 of design 72 (§3.5). Once design 70 seals unicast end to end, a relay can no longer read DSCP. The sender puts an 802.1Q priority tag (VLAN ID 0, 4 bytes) in front of the sealed frame when its class is not normal, and the receiver takes it off.

- The receiver removes exactly one tag, only with VLAN ID 0 and only directly before `0x88B6`, and drops a sealed frame with any other tag. It never acts on the tag.
- The tag goes on before `pack_tracked_data`, so that the end-to-end tag covers it.
- The interface's MTU drops by 38, not design 70's 34.

Only if design 70 is accepted. Draft until design 70's step 2 (wf-t4nl) is built.
