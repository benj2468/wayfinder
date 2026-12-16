---
# wf-35
title: 'security(auth): proven table is not swept on cert-expiry key eviction — route reports usable ~5s after the key is gone'
status: completed
type: bug
priority: normal
tags:
    - 'area::auth'
    - 'effort::S'
    - 'type::security'
created_at: 2026-09-28T04:41:33Z
updated_at: 2026-09-28T04:41:37Z
---

> Imported from GitLab wf-33, opened 2026-08-28, closed 2026-09-06.

Found by the 2026-08 red-team sweep. Severity: **medium** (route-state consistency; transient, metered).

## Mechanism
When a neighbour`s certificate lapses, `OgmAuth::set_time -> evict_expired_neighbors` (`libs/wayfinder/src/auth.rs:1838`) drops its pairwise key. But the engine`s `proven` table (`libs/batman/src/engine.rs`) is a **separate structure that is not swept on key eviction** — unlike `set_auth` (`libs/wayfinder/src/lib.rs:891`) and revocation (`engine.rs:908`), both of which explicitly clear `proven`/`challenged`.

So for up to `MAX_MISSED_PROOFS` intervals after expiry, `proof_current(mac)` stays true, the engine keeps selecting the expired neighbour as next hop, and `has_route` reports a usable route — while the data plane has no key to tag a frame to it (`tag_directed -> live_neighbor -> None`), so the send is dropped at dispatch.

## Impact
Measured: `has_route` true and the local send blackholed simultaneously, for ~5s (window closes when the proof lapses). Single-neighbour, self-healing, and the drop is metered (`untaggable_drop_rate`, not fully silent) — and there is no hijack, since the neighbour is genuinely gone. The defect is that `proof_current`/`has_route` **outlive the key that justifies them**: an app on top of the mesh reads a healthy route and loses data for the window. `attack_expired_credential` samples 30s out and steps over this.

## Fix
Have `evict_expired_neighbors` (or the router around `set_time`) also drop the engine`s `proven`/`challenged` entry for each evicted MAC — the same sweep `set_auth` and revocation already perform. Collapses the window to zero.

## Verified by
`attack_proof_survives_key_eviction_window` in `sim/scenarios/red_team.py` (MR GitLab !150), baselined GAP.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-06.

Fixed on `main` by 8de4cad (`fix(auth): drop a next-hop proof when the key it was answered with is gone`), merged via 4b1f011.

The fix is broader than this issue proposed. Rather than handing the engine the MACs `evict_expired_neighbors` dropped, it sweeps on the predicate *"can the data plane still tag for this peer"* (`BatmanEngine::retain_proven`) — which also covers the case an expiry-only handler would have missed: a live member pushed out of a **full** neighbour-key cache, where no expiry is involved and the clock never moves. Recorded as design 09 §8.10, and pinned by `a_key_evicted_by_cache_pressure_takes_its_proof_too` alongside the expiry test.

`attack_proof_survives_key_eviction_window` is now HELD in the red-team baseline. Observability shipped separately as `proofs_swept` (793a3a5).

---

_Migrated from GitHub issue [#35](https://github.com/benj2468/wayfinder/issues/35), opened by benj2468._
