---
# wf-k4rx
title: 'fix(server): about 64 source addresses churning connects evict a remote client before it authenticates'
status: todo
type: bug
priority: high
tags:
    - agent::security
    - found-by::pentest
created_at: 2027-01-02T17:07:46Z
updated_at: 2027-01-02T17:07:46Z
---

🤖 **security-engineer**: the residual of wf-ntq6, found by the penetration tester's peer review of #785 and reproduced by the principal's review.

**Attacker:** anyone who can send bare TCP connects (no TLS, no credential) to the management port from about 64 IPv4 addresses, each staying inside the per-source connect bucket (burst 20, refill 2/s; `CONNECT_BURST`, `CONNECT_REFILL_PER_SEC` in `libs/wayfinder-server/src/transport.rs`).

**Why:** since wf-ntq6 a full pre-auth cap (64) evicts its oldest holder. Under churn from N sources a slot survives about `64 / (2·N)` s, so a client that needs T seconds from accept to `Authenticate` is evicted once `N ≈ 32 / T`. Remote management (`wayfinderctl --connect`), `SubmitCsr` and `provider vpn enrollment` on the deployed CA (`0.0.0.0:7700`, open to `0.0.0.0/0`) are locked out for as long as the attack runs, at ~130 connects/s total. An on-host client (RTT ≈ 0), so the self-key break-glass and the dashboard's `127.0.0.1` path, survived 250 sources.

**Measured** (loopback, owner through a proxy adding a one-way delay, owner retrying every 300 ms; harness in the pentester's peer review on #785):

| sources | one-way delay | owner in (pentest) | owner in (principal) |
|---|---|---|---|
| 0 | 50 ms | 25/25 | 20/20 |
| 32 | 50 ms | 24/24 | 20/20 |
| 64 | 50 ms | 0/30 (twice) | 0/24 |
| 96 | 50 ms | 2/30 | |
| 48 | 150 ms | 9/13 | |
| 64 | 25 ms | | 24/25 |
| 128 | 25 ms | | 24/26 |

(The 128-source row not locking out suggests the loopback harness does not scale cleanly past 64; take the 64-source rows as the measurement.)

**IPv6:** `SourceLimiter`/`SourceShares` key on the full `IpAddr`, so on a listener bound to `[::]` one host with a /64 has unlimited sources. No current deployment binds v6 (the CA and `containers/node-ble.yml` bind `0.0.0.0`). Equally true before #785.

**Directions** (the owner's call): choose the eviction victim by per-source or per-prefix occupancy instead of pure age, so a client from an address holding one slot outlives a source holding sixteen; or a per-/24 (and per-/64) connect bucket alongside the per-address one.

**Severity:** high, not critical, because the on-host way back survives.
