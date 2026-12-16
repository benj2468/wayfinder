---
# wf-31
title: 'bug(batman): the broadcast dedup table can be permanently poisoned, black-holing flooded traffic'
status: completed
type: bug
priority: critical
tags:
    - 'area::routing'
    - 'effort::S'
    - 'type::security'
created_at: 2026-09-28T04:41:15Z
updated_at: 2026-09-28T04:41:19Z
---

> Imported from GitLab wf-29, opened 2026-08-28, closed 2026-08-29.

Found while evaluating a proposed default-deny rule for wf-30 (see the "rejected alternative" note at the bottom). The proposal itself is not worth building; this is, and it is unrelated to revocation.

## What happens

`EngineState::handle_broadcast` (`libs/batman/src/engine.rs:1219`) deduplicates flooded frames on `(orig, seqno)`:

```rust
if let Some(entry) = self.broadcast_seqno.iter_mut().find(|e| e.0 == orig_ident) {
    if incoming_seqno <= entry.1 {
        return RoutingAction::Consumed; // duplicate or stale
    }
    entry.1 = incoming_seqno;
} else if self.broadcast_seqno.push((orig_ident, incoming_seqno)).is_err() {
    return RoutingAction::Consumed; // table full, drop packet
}
```

Three properties combine badly:

1. **`orig_ident` is `bcast.orig`, read from inside the frame payload** — not `frame.src`. It is attacker-chosen and carries no authenticator.
2. **`broadcast_seqno` is `HVec<(Mac, u32), MAX_ORIGINATORS>`** (`libs/batman/src/lib.rs:253`) — 128 entries on the host profile, **16** on the embedded one (`libs/wayfinder/src/lib.rs:59` and the `define_profile!` example at `:90`).
3. **It is never aged and never evicted.** The only thing that empties it is `EngineState::reset()` (`engine.rs:881-883`), which runs on re-anchoring auth. On overflow the code drops the incoming packet and keeps the existing table — the opposite of the LRU eviction `originator_table` and `LinkQualityTable` both do.

## Two failure modes

**A. Table exhaustion.** Fill the table with fabricated `orig` values and every *subsequent* originator's broadcasts are dropped forever, mesh-wide, until the node restarts. 16 frames is enough on an nRF52840.

**B. Per-victim suppression, and this one is worse.** One frame carrying a victim's `orig` with `seqno = u32::MAX` pins that entry at the maximum. Every genuine broadcast from that victim then fails `incoming_seqno <= entry.1` and is `Consumed` forever. One frame, one victim, permanent, and there is no wraparound handling.

## Who can do it

Anyone on the wire, holding no credential of any kind. Broadcast is the one data-plane class with no authenticator: `strip_directed` (`libs/wayfinder-driver-core/src/lib.rs:155-168`) pairwise-verifies *directed* frames but exempts a multicast dst by construction, since a pairwise tag is not one-to-many. `handle_frame_with_metrics` gates OGMs and keepalives only, so a `Bcast` reaches `handle_broadcast` unauthenticated. That much is known and sequenced (design 09 §8 item 6); the *permanence* of the resulting damage is not documented anywhere in `docs/design/`.

Impact is not limited to broadcast payloads: broadcast is what carries ARP across the mesh, so suppressing a node's broadcasts breaks address resolution to it.

## Suggested fix

Two independent changes, both small, either one useful alone:

1. **Evict rather than refuse.** On a full table, replace the least-recently-updated entry instead of dropping the packet. Matches what `LinkQualityTable::update` and the originator table already do, and turns a permanent black-hole into transient churn.
2. **Bound the seqno jump.** Refuse an entry update that leaps further ahead than a flood could plausibly have travelled, the way the OGM path already reasons about seqno windows, rather than accepting any `u32` as the new high-water mark. This is what stops variant B.

Optionally: only admit an `orig` this node has (or has recently had) a route to. That bounds the table by real topology rather than by attacker input — note it is *not* spoof-proof, but unlike a `frame.src` check it constrains the field the damage is actually keyed on.

**Test-first** per `CLAUDE.md`. The failing tests to write first, in `libs/batman/src/engine.rs`'s test module: (a) fill `broadcast_seqno` to capacity with fabricated origs, then assert a genuine originator's broadcast is still flooded; (b) feed one frame with a victim's `orig` and `seqno = u32::MAX`, then assert the victim's next real broadcast is still flooded.

## Rejected alternative, recorded so it is not re-derived

The idea that surfaced this was: drop data-plane frames whose `frame.src` has no originator entry. It should **not** be built:

- Unicast/Mcast are already pairwise-authenticated with replay counters by `strip_directed` on every driver shell, so the gate is dead code for them. (The comment at `libs/wayfinder/src/lib.rs` claiming BCAST/UNICAST/MCAST are all unauthenticated is stale and has been corrected on the branch for wf-30 — it had already propagated into two tickets and an MR.)
- For broadcast it is defeated by copying a member MAC off the air into `frame.src`, which design 09 §4 already documents as a working primitive in this tree — and §4 had already evaluated and rejected the equivalent `live_neighbor(src)` lookup for exactly that reason.
- It does not even address this bug, which keys on `bcast.orig`, not `frame.src`.
- It adds a real bootstrap black-hole: under lazy cert distribution a new neighbour's first OGM returns at `NeedCert` *before* the engine inserts it, so its broadcasts would be dropped for the duration of the cert fetch.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-08-28.

The 2026-08 red-team sweep independently reproduced both failure modes as measured simulator attacks, now in `sim/scenarios/red_team.py` (MR GitLab !150), baselined GAP:

- **Mode A (table exhaustion)** — `attack_broadcast_dedup_table_exhaustion`: 400 ghost-originator `Bcast`s saturate the table; the next genuine originator`s first broadcast is dropped for want of a slot.
- **Mode B (per-victim suppression)** — `attack_broadcast_seqno_blackhole`: one forged `Bcast(orig=victim, seqno=0xFFFFFFFF)` pins the entry; the victim`s genuine broadcasts are all `Consumed` thereafter.

When this is fixed, both attacks flip GAP→HELD and the baseline in `test_red_team.py` updates alongside.

---

_Migrated from GitHub issue [#31](https://github.com/benj2468/wayfinder/issues/31), opened by benj2468._
