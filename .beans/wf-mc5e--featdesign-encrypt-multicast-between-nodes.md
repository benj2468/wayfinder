---
# wf-mc5e
title: 'feat(design): encrypt multicast between nodes'
status: draft
type: feature
priority: normal
tags:
    - effort::L
    - agent::security
created_at: 2026-12-27T01:00:00Z
updated_at: 2026-12-31T13:54:00Z
blocked_by:
    - wf-b7rd
---

🤖 Ben, reviewing design 70 (2026-12-27): "I would like to support some form of encrypted multicast." Design 70 encrypts it hop by hop, so relays outside the group can still read it. This bean closes that.

Start from the footnote in design 70 §3.4 (Ben agreed, 2026-12-27): nodes join themselves, and the auth provider lists members only for groups that must be private. The rest is for this bean's own design, with airtime first.
