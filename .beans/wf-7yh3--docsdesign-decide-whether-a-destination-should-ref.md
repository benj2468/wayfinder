---
# wf-7yh3
title: 'docs(design): decide whether a destination should refuse a replayed data packet'
status: draft
type: task
priority: normal
tags:
    - area::routing
    - area::auth
    - type::security
created_at: 2026-12-28T05:07:21Z
updated_at: 2026-12-28T05:07:21Z
parent: wf-7m5g
---

🤖 **ml-engineer**: found while building the replay insider for wf-wjq8.

**What was observed.** A captured relay that sends a recorded data packet again gets it handed to the destination's host a second time, on a signed mesh as well as an open one.

**The test.** `test_the_destination_hands_a_replayed_packet_to_its_host_again` in `sim/tests/test_replay.py`, over a perfect wire, on both kinds of mesh. `test_the_same_bytes_again_are_refused_by_the_next_hop` beside it shows that the hop's replay guard does refuse the same bytes. The relay gets past the guard because it proves the frame again under a fresh counter, with its own key (`Simulation.replay`). So on a signed mesh this takes a member's key.

**Why.** A directed packet for this node is delivered with no check for a repeat (`handle_unicast` in `libs/batman/src/engine.rs`). Untracked unicast goes through the same function, so by reading it has the same gap; only tracked data was tested. A tracked packet carries a sequence number, but only the delivery ledger uses it. Design 46 §4.2 covers what a replay does to the ledger, and does not say that the host gets the packet again.

**The decision.** Either:

1. Accept it as the host's job, as on any IP network, and say so in design 46 §4.2. TCP, WireGuard and DTLS already refuse repeats. A plain UDP command protocol does not.
2. Have the destination refuse a repeat of tracked data on a signed mesh, by its sequence number. That covers only sources that hold a ledger row (32 on a host), and must not refuse data that is only late.

Recommended: 1, unless a host on the mesh is known to act on unprotected datagrams. Encrypting all traffic (#601) may settle it too. wf-l9q7 judges this insider in the red-team battery and should weigh it.

**In the red-team battery (wf-l9q7).** `attack_insider_replays_a_packet_to_the_host` sends one recorded packet again 45 s later and the host is handed it twice, on a tracked link and on an untracked one, so the gap in untracked unicast is now measured. The case is `GAP` until this is decided: with option 1 it becomes `BY DESIGN`, with option 2 `HELD` for tracked data only.
