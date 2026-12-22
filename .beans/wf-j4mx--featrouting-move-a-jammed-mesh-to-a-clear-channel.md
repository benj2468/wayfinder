---
# wf-j4mx
title: 'feat(routing): move a jammed mesh to a clear channel together (design 52)'
status: draft
type: epic
priority: normal
tags:
    - area::routing
    - area::driver
    - area::sim
    - needs-design
created_at: 2026-12-22T01:00:00Z
updated_at: 2026-12-22T01:00:00Z
---

No node notices that it is jammed, and no radio changes channel after boot. Design 52 (`docs/design/52-channel-agility.md`) proposes the rule: a radio that stops hearing all its neighbours announces the next channel of a shared list on the old one, then goes; each neighbour passes the announcement on and follows; a radio left behind searches.

Done in the simulator: `sim/src/wayfinder_sim/agility.py`, measured by `sim/scenarios/anti_jam_sweep.py`.

Left, in design 52 §9's order:

- [ ] Simulate mobile fields, partial and moving jammers, and the limit on how often a captured member can move the mesh.
- [ ] The state machine and the `ChannelState` packet in the router.
- [ ] `LinkT::set_channel`, for nRF52840 802.15.4 first.
- [ ] Two boards and a jammer, over cable or in a shielded box (needs Ben).
- [ ] Announce on a second radio in another band.

Needs Ben's answers to the decisions in §9.
