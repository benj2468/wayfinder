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

Design 70 §3.4's direction: use the same sender keys end to end, and relays pass the frame on unopened. One transmission for all.

**Who gets the key.** Announcing that you joined is not enough: a relay could join to read. Ben agreed (2026-12-27) that membership "will need to somehow be provided by the auth provider". The design must say how a node proves it may join, and what happens when the provider is unreachable.

The design must say, with airtime first:

- the cost of handing a key to each member over several hops, against sending each member its own copy, by group size
- when a key changes, since a leaving or revoked member still holds it
- what happens to a member that was offline when it changed
- what mDNS and ROS 2 discovery do, whose groups everyone joins

## Ways to replace a key

Ben asked whether Shamir secret sharing could help. It can, for shutting a node out: one flooded message lets everyone else work out the next key. Compare these on airtime, for groups of up to 32:

| | message, `r` nodes shut out of `n` | limits |
|---|---|---|
| wrap the new key for each member | one key per remaining member | simplest, standard cryptography |
| secret sharing ([Naor and Pinkas](https://www.wisdom.weizmann.ac.il/~naor/PAPERS/fc2000_abs.html)) | grows with the nodes shut out, not the members | safe only while at most a fixed number `t` are shut out or work together; the basic form works once |
| key tree ([Naor, Naor and Lotspiech](https://iacr.org/archive/crypto2001/21390040.pdf)) | at most `r log2(n/r)` keys, or `2r - 1` with more keys stored | no limit on nodes working together; ordinary symmetric keys |

The key tree looks the better fit of the last two, but neither has been tried here. Check for both:

- we would own the cryptography, unless an audited library exists
- they need one party to hand out the starting secrets, the auth provider, so they suit one key per group better than one per sender. With one key per group, any member can pose as another
- a flood is sent by every relay, so count transmissions, not only message size
- nodes shut out earlier must be named again each time, until the starting secrets are replaced
