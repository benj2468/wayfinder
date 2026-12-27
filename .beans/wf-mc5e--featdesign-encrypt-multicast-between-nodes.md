---
# wf-mc5e
title: 'feat(design): encrypt multicast between nodes'
status: draft
type: feature
priority: normal
tags:
    - area::auth
    - effort::L
created_at: 2026-12-27T01:00:00Z
updated_at: 2026-12-27T03:45:00Z
blocked_by:
    - wf-b7rd
---

🤖 Ben, reviewing design 70 (2026-12-27): "I would like to support some form of encrypted multicast." Design 70 encrypts it hop by hop, so relays outside the group can still read it. This bean closes that.

The auth provider decides who is in a group (Ben agreed, 2026-12-27). How the keys work is open, for this bean's own design, with airtime first.
