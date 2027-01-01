---
# wf-bc5t
title: 'fix(auth): broadcasts cross between meshes that share a channel'
status: completed
type: bug
priority: normal
tags:
    - effort::M
    - agent::security
created_at: 2026-12-25T00:54:02Z
updated_at: 2026-12-31T13:53:59Z
---

🤖 Found while measuring design 65.

`Bcast` frames carry no proof (`required_proof` in `libs/wayfinder-driver-core`), so a node delivers and re-floods a broadcast from a radio in another mesh. Two authenticated meshes with different ids on one simulated channel reject each other's adverts, but an ARP-like broadcast from one was delivered by both nodes of the other. In practice one mesh's DHCP server can hear the other's clients, and each pays airtime for the other's broadcasts.

Options:
1. Sign broadcasts as fan-out multicast already is (`RequiredProof::Fanout`). It costs a signature per frame.
2. Design 27's link encryption, which also checks broadcasts at each hop.

Until then, separate meshes by channel, or by EtherType on raw Ethernet.

## Summary of Changes

Option 2 (wf-b7rd, design 70 §3.3): with `encryption:` set, broadcasts are sealed on each hop, and a node refuses another mesh's broadcast, and an outsider's, at the first hop. Encryption is off by default, and a node without it still delivers a foreign broadcast: until it is on, separate meshes by channel, or by EtherType on raw Ethernet.
