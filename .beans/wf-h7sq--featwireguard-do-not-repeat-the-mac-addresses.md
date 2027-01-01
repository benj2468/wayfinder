---
# wf-h7sq
title: 'feat(tap): do not repeat the mac addresses in a sealed frame'
status: completed
type: feature
priority: normal
tags:
    - effort::M
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T16:12:06Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §4. Both ends of a sealed frame are known: the destination from the mesh header, the source from the session. Leaving out the two MACs saves 12 bytes a frame, so sealing costs 22 instead of 34. Both ends must have it, so do it before release. It also means the MACs can no longer be rewritten in transit, which today only design 70 §3.2's receive check stops.

Done when every message type survives the round trip and the parser has a fuzz target.

## Summary of Changes

- A sealed data message (keepalives included) is now `0x88B6 ‖ WireGuard data message`, with no MAC addresses: 22 bytes over the plain frame, not 34.
- The mesh header names no source, so the receiver takes it from the session: each session keeps the receiver indices this node gave out in its handshakes.
- Handshakes, cookie replies and `KeyReq`/`KeyAns` keep their Ethernet header. No session says yet who sent them, and the handshake limit and cookie reply need the source.
- `FrameIo::recv_to` lets the host device name the node a payload is for. The traffic classifier treats a sealed data message as normal instead of reading a counter as its EtherType.
- A data message up to 35 bytes may have been padded by Ethernet (`RawL2`), and nothing in it says its length, so the receiver also tries it shorter, down to a keepalive's 32 bytes (design 70 §3.2).
- Fuzz target `sealed_frame` feeds changed and truncated real data messages. At a195debb, `cargo fuzz run sealed_frame` for 120 s: 10194 runs, no crash.
- Callers: the driver reads the host device through `recv_to` in its loop (`libs/wayfinder-driver/src/driver.rs:1429`) and its drain (`driver.rs:2177`); the tap's `Encrypted::recv_to` (`bins/wayfinder-tap/src/encrypt.rs:94`) hands it each sealed message with the node it is for.
- Round trip: every message type crosses the in-crate harness (`src/tests.rs`), and the key swap, handshakes and data each way cross two tick-driver routers and a relay (`tests/through_routers.rs`). `nix/tests/encryption.nix` was not run: this machine has no KVM.
- Review: one index table is shared by all sessions, and a data message is tried under every session that lists its index, since a session also keeps freed ones.
