---
# wf-3fh2
title: 'fix(routing): data is routed onto a link that sends none, though another way works'
status: completed
type: bug
priority: normal
tags:
    - area::routing
created_at: 2026-12-28T03:44:49Z
updated_at: 2026-12-28T03:48:54Z
---

Found by reading the router; reproduced in `wayfinder-test`. Not seen in the field.

A link with `tx_data` off sends no data. `LinkFeatures` promises that a node never advertises a route it cannot honor there. The router checked this only for the link an OGM's first copy arrived on:

- selection takes a neighbour that can only be reached on such a link, even when a relay works, and the node's own packets are dropped;
- a neighbour behind the node is given that route when the working copy arrives first, and its packets are dropped at the node. When the other copy arrives first, the working route is not advertised for that number;
- with two links to one neighbour, the faster one is used even if it is the one that sends no data.

## Summary of Changes

A neighbour this node can reach only on links with `tx_data` off now ranks below every other next hop (`rank` in `libs/batman/src/engine.rs`), and a re-flood offers only a path this node sends data on (`offered_path`). Of two links to one neighbour, data takes the one that sends it (`interface_toward` in `libs/wayfinder/src/lib.rs`). It applies on every target: `CentralRouter::set_link_features` feeds it, and every driver shell routes through these functions.

Nodes that turn `tx_data` off together can pick each other from offers made before. Two rules end that:

- a number heard only where no data is sent is not passed on until a neighbour that does get data brings it (`reflood_due`), or three or more nodes renew the ring on every OGM;
- a path silent for three of its intervals no longer counts as one data can be sent on (`rank`).

On an authenticated mesh with two links to one neighbour, turning `tx_data` off where it proved itself makes a new challenge due at once (`proof_needs_refresh`), which goes only to links that send data, so the proof and the data move there.
