---
# wf-t4nl
title: 'feat(tap): encrypt unicast end to end on the tap'
status: completed
type: feature
priority: high
tags:
    - effort::L
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T15:57:10Z
parent: wf-w1rg
blocked_by:
    - wf-k9rv
---

🤖 Design 70 §3.2 and §3.6. `wayfinder-tap` seals each unicast frame for the member that owns its destination MAC, with `gotatun-noise`, on the interface it already has. A trial worked: the patch is in `design-70/one-interface/` at commit `9158c006` on `claude/project-thread-le752i`.

The WireGuard key is the node-signed one from wf-70hk, not the certificate's.

From PR #606, reuse the member tracking, the clock rule, the computed address, the router and key accessors and the NixOS test.

Done when:

- IPv4, IPv6 and a non-IP frame cross a relay that cannot read them
- a plain unicast frame from the mesh is refused, and nothing leaves plain in `strict`
- a frame whose `src` is not the session's peer, or whose `dst` is not this node, is dropped and counted
- revoking a member ends its session, and a member whose clock went back recovers
- an address belongs to the first member that claimed it, and another's claim raises an alarm. A claim ends, and is limited, as §3.6 says
- a computed IPv6 address is answered locally and cannot be taken
- the parser of sealed frames has a fuzz target
- it runs on an x86 CPU without SSE4.1, which needs `chacha20` 0.10.2 or later
- a whole node has run on 64-bit ARM. So far only the library has, emulated

## Summary of Changes

- `libs/wayfinder-encrypt` (new, host only, no I/O; `gotatun-noise` reads the real clock for its own timers): seals and opens unicast with `gotatun-noise`, drives wf-70hk's `KeySwap`, resets a session with no handshake for 180 s, keeps the address claims and answers lookups for computed addresses. Fuzz target `sealed_frame`.
- `wayfinder-tap`: the TAP wrapper, a 1 s look at the router, `encryption: {}` / `mode: check`, the MTU lowered by 34, and the computed address on the TAP.
- `OgmAuth::advertised_members`, `RouterHandle::inspect`, `Config::encryption`.
- `nix/tests/encryption.nix`. CI does not build or run it yet: wf-28lj (infra) wires it in.

Checked:

- Three real `wayfinder-tap` nodes (debug build, raw-L2 links, network namespaces) on an aarch64 host, an Apple silicon Mac under VMware, so a virtualized CPU and not emulation: IPv4, computed IPv6 and a non-IP frame crossed the relay, none readable there (9 readable frames without encryption), and revoking a node ended its session. This run predates the handshake limiter, and was not repeated after it.
- The crate's tests, built for x86-64 (musl), pass under `qemu-x86_64 -cpu qemu64`, which has no SSE4.1. The whole node was not built for x86 that way.

Not done or different:

- The NixOS test evaluates but has never been built or run, locally or in CI (wf-28lj).
- A member whose clock went back is tested in the crate, not with real nodes.
- Broadcast and multicast are plain until wf-b7rd, so their claims are unauthenticated (wf-79bt).
- Address refusals raise the `IdentityConflict` alarm rather than a new kind.
- At most 128 members have sessions (design 70 §6), though a host's router knows 1024.
- The counters are on `Encryptor` only; the management API is wf-g3sx.

After review: incoming handshakes now pass WireGuard's `RateLimiter` (`mac1`, then a cookie past 10 a second from one source MAC) before any key exchange or session. A host frame of the sealed type (`0x88B6`) to a group address is now dropped, as a unicast one was.
