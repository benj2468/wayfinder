---
# wf-wisb
title: 'fix(routing): a frame sent from our own address still gets a link-quality row'
status: completed
type: bug
priority: low
tags:
    - area::routing
created_at: 2026-12-24T19:45:12Z
updated_at: 2026-12-24T23:22:54Z
---

🤖 **routing-engineer**: found in the principal engineer's review of PR 559, by reading the code. Not reproduced.

`CentralRouter::handle_frame` (`libs/wayfinder/src/lib.rs`) records the link quality of every sender that is not shunned, before the engine sees the frame. It never asks whether the sender is this node. A flood goes out every interface, so a node with two interfaces on one segment hears its own frames, and each one creates a row for itself. The tick removes the row and the next echo puts it back.

**Why it matters.** The row was just heard, so it ranks well, and a new row is always admitted: in a full table it evicts a real neighbour.

PR 559 drops an OGM whose link source is our own address, and `handle_keepalive` already drops keep-alives. The broadcast, unicast and multicast handlers in `handle_rx` (`libs/batman/src/engine.rs`) have no such check.

**A failing test would** hand a router with a full link-quality table a frame whose link source is its own address, and assert that every neighbour's row is still there and none exists for the router itself. One check at the top of `handle_frame` probably fixes every case.

## Summary of Changes

Reproduced: with 64 neighbors in a full link-quality table, hearing our own broadcast back made a row for this node and evicted a neighbor.

`CentralRouter::handle_frame_with_metrics` now drops any frame whose link source is this node's own address (`libs/wayfinder/src/lib.rs:2054`), before it makes a link-quality row, reaches the engine or is delivered. Its air time still counts in the interface's receive rate, as a revoked sender's does. All the drivers receive through it (`libs/wayfinder-driver-core/src/lib.rs:954`).

This also closes something the bean did not name: on a mesh without authentication, a frame forged with our own address as its sender was delivered to the host.
