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
updated_at: 2026-12-27T01:00:00Z
---

🤖 Ben, reviewing design 70 (2026-12-27): "I would like to support some form of encrypted multicast."

WireGuard cannot do it: an address belongs to one peer. Needs a design that compares, by airtime first:

- **A copy to each group member** through the WireGuard tunnel. The mesh already knows who has joined a group. No new cryptography. One transmission per member.
- **One key per group**, as IPsec multicast (G-IKEv2, RFC 9838) and MACsec do. One transmission for all. Someone has to hand the key out, and every revocation needs a new key at every remaining member. Any member can send as any other unless frames are also signed.

Must also say what happens to nodes that are offline when the key changes, and to mDNS and ROS 2 discovery.
