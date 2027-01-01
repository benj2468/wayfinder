---
# wf-v4qa
title: 'feat(tap): computed ipv4 addresses'
status: completed
type: feature
priority: normal
tags:
    - agent::security
    - effort::M
created_at: 2026-12-27T00:55:00Z
updated_at: 2026-12-31T13:53:58Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §3.6. Give each node an IPv4 address with 22 bits computed from its key, in a range the operator can set, so that IPv4 programs also have an address no other member can take.

Two nodes can get the same one (about 1 mesh in 8,500 at 32 nodes), so the authority refuses to enrol a node whose 22 bits are taken, and that node makes a new key. The certificate does not change and nothing is added on the air.

## Summary of Changes

- `wayfinder-auth` has the shared hash (`address_hash`, `computed_ipv4_host`, 22 bits).
- `encryption.ipv4_range` (first address of a /10) turns the IPv4 address on. No default: any range could already be in use. `wayfinder-tap` adds the address to the TAP, answers the host's ARP for members' addresses itself, and accepts an address in the range only from the key that computes it.
- The authority refuses a CSR, and an approval, whose 22 bits another live member (or the authority's own node) has. Holders keep re-enrolling and renewing.

Limits:
- "That node makes a new key" is the operator's step; the refusal says to. Nothing does it automatically.
- `wayfinderctl cert issue` signs offline and checks nothing. Of devices that collide that way, the first seen keeps the address (neither, if both appear at once), and the other is logged at `warn` and given none.
- The NixOS test now pings the computed IPv4 address but has not been built or run.
- A person's session certificate is given no computed IPv4 address, because its holder picks the key and could grind one that computes a device's.
- `encryption.ipv4_range` must be unicast address space.
