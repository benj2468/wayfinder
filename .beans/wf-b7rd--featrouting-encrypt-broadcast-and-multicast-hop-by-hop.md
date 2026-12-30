---
# wf-b7rd
title: 'feat(routing): encrypt broadcast and multicast hop by hop'
status: todo
type: feature
priority: high
tags:
    - area::auth
    - area::driver
    - effort::L
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-27T06:20:00Z
parent: wf-w1rg
blocked_by:
    - wf-l5cy
---

🤖 Design 70 §3.1 and §3.3, design 27 §4.1. The router keeps the keys, and the driver core opens and seals, so the host, embedded and simulator drivers behave alike. It covers every frame with user data that is not already sealed end to end, and no routing message.

Done when:

- a broadcast relayed over several links is unreadable on each, and delivered once
- an outsider's or another mesh's broadcast is refused at the first hop. This completes wf-bc5t
- a silent mesh sends nothing extra, measured in the simulator, as is the airtime of a crowded LoRa channel in use
- revoking a neighbour changes the keys it held
- forged frames on a LoRa channel cause no more airtime than §3.3 says, in the simulator, and honest nodes still join
- after two revocations a minute apart on LoRa, every remaining neighbour's broadcasts are readable again without waiting for the budget's refill
