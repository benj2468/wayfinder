---
# wf-17
title: 'fix(wayfinder-auth): OGM forwarder is never authenticated — next-hop hijack and silent blackhole'
status: completed
type: bug
created_at: 2026-09-28T04:40:00Z
updated_at: 2026-09-28T04:40:04Z
---

> Imported from GitLab wf-15, opened 2026-08-27, closed 2026-08-27.

## Summary

The OGM signature authenticates the **originator's identity**, but the
originator table stores a claim about a **link** — "orig is reachable via
`frame.src`". Nothing about the *forwarder* is ever checked, and the OGM
authenticator is publicly verifiable (it has to be, for one-to-many flooding)
over static content (`orig || seqno || cert`). So possession of a valid OGM
proves nothing about the possessor.

Found empirically by the red-team suite (`sim/scenarios/red_team.py`,
2026-08-22) and re-measured 2026-08-23. Two of the four gaps it reported are
this one bug.

## The two observed attacks

**1. Unauthenticated relay → silent blackhole.** An outsider re-floods a
member's captured signed OGM under its *own* link-layer src — exactly what
every legitimate BATMAN relay does. Victims install a route with the outsider
as next hop. It is not interception: the data plane has no pairwise key for an
unverified next hop, so frames are dropped at dispatch. But the victim gets no
signal — `has_route` says yes and the sends vanish.

**2. Live-seqno replay → next-hop hijack.** Not limited to a receiver with no
prior state. The engine accepts `incoming_seqno >= record.last_seqno`
(`libs/batman/src/engine.rs:1020` — equal, not just greater). An attacker
riding the *current* seqno (free — she hears the same flood) replays it under
the originator's spoofed link-layer src with TQ maxed, TQ being outside the
signature. Measured: `computed_tq` 245 beats a legitimate 2-hop 235, and
`best_next_hop` flips to the attacker.

## Two fixes already ruled out

- **`>` instead of `>=` to install a new path.** A speed bump only. Eve replays
  seqno N+1 before the legitimate copy lands and wins a race she is favoured in,
  being one hop closer.
- **Gating route selection on keepalive liveness.** The keepalive has the *same*
  defect (`domain || src_mac || bucket` — public, static), so it cannot fix
  itself. Its 60s bound (`(TOLERANCE+1) * BUCKET_SECS`) doesn't even bite
  against an attacker adjacent to a live originator: Alice--Eve--Bob with Alice
  out of Bob's range gives Eve a fresh keepalive every interval, indefinitely.

Note a timestamp inside the OGM signature does **not** fix the hijack either —
Eve replays the *current* OGM and is always inside the freshness window. It
closes only the stale-OGM-at-a-rebooted-node case.

## Settled direction

The data plane already has the answer in `verify_directed`
(`libs/wayfinder/src/auth.rs`): a pairwise, receiver-bound key plus a
per-neighbour strictly-monotonic receive counter — IPsec's SA model.

Give the control plane the same thing **without touching the broadcast OGM**:

- Keep the public signature for the claim "orig is a member, seqno N".
- Verify the *separable* claim "orig is reachable through me" **pairwise and on
  demand**: challenge the proposed `best_next_hop` with a fresh nonce and
  require a `frame_tag` response under the pairwise key.

Next-hop changes are rare, so this stays off the hot path, and the OGM wire
format is unchanged — which matters for the 164-byte LoRa fragment payload.

**Residual, accepted:** a wormhole, where Eve relays the challenge to a live
Alice. Relaying honestly *is* a working route, so stopping it drops a real
path; killing it needs distance bounding, impractical on LoRa.

## Testing

The attacks are already pinned as tests in `sim/tests/test_security.py` and
`sim/tests/test_adversary.py`, classified GAP. The fix flips them to HELD, so
regression coverage is in place before the work starts.

**Trap when writing new probes:** `get_egress_interface` / `route_via` /
`reachable` fall back to the link-quality table, which is populated on *receipt*
before the auth verdict — they resolve an interface for a peer whose every OGM
was rejected. Ask `Simulation.admitted` (verified certs) or `has_route`
(originator table) instead.

*Filed from red-team findings recorded 2026-08-22/23; verified still present in
`main` on 2026-08-27.*

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-27.

Closing as already fixed — this was filed from a stale memory of the red-team
findings without checking the current implementation. The next-hop proof landed
and is exactly the "settled direction" described above.

**Where it lives now:**

- `OgmAuth::issue_challenge` / `answer_challenge` /
  `verify_challenge_response` (`libs/wayfinder/src/auth.rs:1496-1620`) — nonce
  from a monotonic counter feeding a PRF, response tagged under the pairwise
  key with a domain-separated context.
- `BatmanEngine::note_proven` (`libs/batman/src/engine.rs:128`) records the
  proof; the engine holds the timestamp but never the key material.
- **The gate itself:** `BatmanEngine::next_hop` (`engine.rs:88-92`) filters
  candidate paths on `proof_current(now, p.neighbor_ident)`. Deliberately on
  the hot path, recomputing from `paths` rather than reading the cached
  `best_next_hop` — gating only the cache would have left forwarding open to
  exactly the next hop the cache refused.
- `poll_due_challenges` in `wayfinder-driver-core` drives renewal on its own
  schedule, decoupled from the OGM timer.

Both reported attacks are answered: an unauthenticated outsider has no pairwise
key to answer with, and a member replaying under a spoofed link-layer source
cannot answer a challenge addressed to the MAC it spoofed.

`next_hop_unproven_ok` (`engine.rs:113`) is the one deliberate exception,
scoped to the certificate-control plane so that proving a neighbor does not
deadlock on fetching the certificate needed to prove it. Documented as "the
data plane must never use this."

The regression coverage was flipped rather than removed —
`sim/tests/test_adversary.py::test_a_replayed_ogm_cannot_take_an_established_route`
records it directly: *"This test asserted the hijack until the next-hop proof
landed... Freshness was never the fix; proving the forwarder was."*

Residual, accepted at design time: a wormhole, where the attacker relays the
challenge to the genuine originator. Relaying honestly is a working route, so
stopping it drops a real path; killing it needs distance bounding, impractical
on LoRa.

---

_Migrated from GitHub issue [#17](https://github.com/benj2468/wayfinder/issues/17), opened by benj2468._
