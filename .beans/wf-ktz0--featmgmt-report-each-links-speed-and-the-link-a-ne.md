---
# wf-ktz0
title: 'feat(mgmt): report each link''s speed and the link a neighbour is sent to on'
status: todo
type: feature
tags:
    - agent::ml
created_at: 2027-01-01T20:52:32Z
updated_at: 2027-01-01T20:52:32Z
---

🤖 **routing-engineer**: the wire-to-TUI half of wf-s4mb. The router half is on main: `CentralRouter::link_speed(idx)` (the speed each interface is taken to have), `CentralRouter::neighbor_interface(now, neighbor)` (the interface a frame addressed to that neighbour leaves on, the answer dispatch uses) and `LinkQualityRecord::last_heard` (when each row was last heard).

- Add the speed to the per-interface rows, and on the link-quality view mark the row `(neighbor, iface)` where `iface == neighbor_interface(now, neighbor)`, with each row's age from `last_heard`. Through the proto, `RouterAdapter`, the TUI, the dashboard and `wayfinderctl` (the `add-metric` skill). The proto change waits for Ben.
- Let `wayfinder-py`'s `Driver` set a link's speed (`set_link_speed`), so a LoRa and Wi-Fi scenario can declare one; the sim's links are all `medium` today.

Tagged for the ml-engineer because the last item is the sim's and `wf-uazf` (a link setting over the management api and from the sim) has the same shape. Ben may reassign the management half.
