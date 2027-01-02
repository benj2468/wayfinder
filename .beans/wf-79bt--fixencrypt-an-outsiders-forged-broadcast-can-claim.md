---
# wf-79bt
title: 'fix(encrypt): an outsider''s forged broadcast can claim an address under a member''s MAC'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T15:57:00Z
updated_at: 2027-01-01T15:57:00Z
parent: wf-w1rg
---

🤖 wayfinder-encrypt records address claims from ARP and neighbour discovery, broadcast ones included (design 70 §3.6). Until broadcast is encrypted hop by hop (wf-b7rd), nothing authenticates a broadcast frame's src (wf-bc5t). So anyone on the medium can claim an unclaimed address in a member's name, and the real owner is refused until the claim has been idle for 10 minutes, which the attacker can keep from happening. The same applies to a computed address as the source of a forged multicast packet under its owner's MAC: it is accepted.

Found while building wf-t4nl. Found by reading, no failing test yet. Check whether wf-b7rd closes it: a member can still forge a neighbour's broadcast afterwards (design 70 §6).
