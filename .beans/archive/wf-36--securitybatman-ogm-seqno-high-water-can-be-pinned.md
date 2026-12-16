---
# wf-36
title: 'security(batman): OGM seqno high-water can be pinned by a keyless replay, denying route acquisition to a rebooted member'
status: completed
type: bug
priority: normal
tags:
    - 'area::routing'
    - 'effort::M'
    - 'type::security'
created_at: 2026-09-28T04:41:40Z
updated_at: 2026-09-28T04:41:46Z
---

> Imported from GitLab wf-34, opened 2026-08-28, closed 2026-09-06.

Found by the 2026-08 red-team sweep. Severity: **medium**. Distinct from the *broadcast* dedup poisoning in wf-31 — this is the **OGM** originator high-water, a different code path.

## Mechanism
The OGM signature covers `SIG_DOMAIN ‖ orig ‖ seqno ‖ cert` (`OgmAuth::signed_message`) but carries **no freshness/monotonicity requirement**, and the per-originator high-water resets to 0 on every fresh engine and never persists across a reboot (`BatmanEngine::new`). Route freshness is `is_new_seqno = incoming_seqno > last_seqno` with a strict, persistent, non-wrapping high-water.

A keyless outsider who once recorded a member`s OGMs (or heard it on another segment where it had a higher seqno) replays one captured, genuinely-signed high-seqno OGM. That pins the receiver`s high-water for that originator. After the member reboots it re-emits low seqnos, which are all discarded as stale — so a fresh/rebooted receiver never acquires a route to it.

## Honest boundary (measured)
An *already-established, still-adjacent* route **survives** the pin: `best_next_hop` stays cached and the member keeps answering next-hop challenges, so the proof gate holds there. The break is on **route acquisition**.

## Fix direction
Bind a coarse freshness/time bucket into the OGM signature (design 09 §2 already contemplates this), or bound/age the high-water so a single stale replay cannot pin it. Full closure likely comes with the per-link/group-key ("MACsec-shaped") work in design 09 §4.

## Verified by
`attack_ogm_seqno_highwater_jam` in `sim/scenarios/red_team.py` (MR GitLab !150), baselined GAP.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-01.

## Rescoping: the pin is not permanent, and the next-hop challenge already covers most of this

Re-read against the code, the mechanism above is real but the impact is narrower than stated, and the fix direction changes accordingly.

### The high-water is not persistent state — it dies with the record

There is no OGM-seqno table analogous to `broadcast_seqno`. `last_seqno` lives *inside* `OriginatorRecord`, and `purge_stale` drops the whole record once no live path remains (`engine.rs:578`). So the poison has exactly the lifetime of the record holding it.

Nothing the victim hears from the real originator refreshes that record while the pin is in place: every write to `record.last_heard` and `path.last_heard` sits inside the `incoming_seqno >= record.last_seqno` branch (`engine.rs:1048`, path update at `1070-1090`). A rebooted `hq` emitting low seqnos refreshes nothing.

So a **one-shot** replay plays out as: pin → `hq`'s OGMs rejected → no path refreshed → `path_stale` fires at `MAX_MISSED_OGMS × interval` (6 intervals, `lib.rs:67`) → paths empty → **record dropped, high-water gone** → `hq`'s next OGM creates a fresh record at `last_seqno = 0` and is accepted. Self-healing, bounded by ~6 OGM intervals.

That also corrects this issue's "honest boundary" note in the other direction: an already-established route does *not* survive indefinitely either — `hq`'s real path ages out on the same budget. It simply doesn't matter, because the poison ages out with it. The same reasoning means an ordinary originator reboot (no attacker) already recovers within 6 intervals.

### The challenge gates selection, not learning

Worth stating explicitly, since it is the natural next question: the next-hop challenge (design 09 §4) does **not** stop the replay from being learned. `src_proven` is read once (`engine.rs:986`) and used in exactly one place — the `best_next_hop`/`max_tq` block at `engine.rs:1103-1118`. The high-water advance, `record.last_heard`, and the path push/refresh all run regardless.

What the challenge does buy is that Eve never becomes the next hop (`recompute_best` skips unselectable paths and clears the field, `engine.rs:595`, `610`). So the victim ends up with a live originator entry, `best_next_hop = None`, and no interception — a denial, not the blackhole-plus-read of gap 2.

Two variants, one of which is self-defeating:

- **`frame.src = eve`** — the attack. Unprovable path, record pinned alive, `hq` unreachable.
- **`frame.src = hq`** (spoofing a MAC copied off the air) — *not* an attack. The challenge goes to `hq`'s MAC and the real, adjacent `hq` answers it, so the path is selectable and traffic flows. Eve is only keeping a correct route alive with a stale seqno.

### What is actually left

An unprovable path is still a path, so `retain(|_, r| !r.paths.is_empty())` keeps the record — and its high-water — alive. Eve holds the denial by re-sending the *same* captured frame: `>=` at `engine.rs:1048` admits an exact duplicate with no dedup gate ahead of it, refreshing her path each time. The cadence blend is gated on `>` (`engine.rs:1075`), so her `interval_estimate` stays zero and her path ages on `seed_interval()` — she need only retransmit once per `6 × i_max` to hold it.

That is a sustained-transmission DoS, which §8 item 6 already accepts as the stopping point for the broadcast case: *"an attacker injecting continuously … is a flood, which an outsider can mount against this protocol regardless; the change is that it can no longer be a one-shot with permanent effect."*

### Fix

Neither the §2 time bucket nor a `BroadcastSeqnoEntry`-style resync watch is needed — the record already self-corrects by ageing out. The narrow defect is that a **non-advancing OGM refreshes the path it arrived on**, which is what converts one captured frame into an indefinite hold.

Gate the path refresh in `handle_ogm` on a strictly-new seqno *for that path*. Legitimate paths pay nothing (an originator emits a new seqno every round; the `==` case is a same-round copy via a second neighbour, which arrives once per path), and a frozen replay then holds nothing: Eve's path ages out at 6 intervals, the record empties, the high-water resets.

Residual, stated honestly: Eve can still hold the pin with a captured *window* of increasing seqnos, paced out — bounded by how many she recorded, and she cannot loop (replaying `H` after reaching `H+n` fails the `>=` gate outright). Full closure stays with the per-link/MACsec-shaped work in §4/§8 item 6.

Considered and deliberately left out of scope: gating `record.last_heard` (`engine.rs:1054`) the same way. It only orders eviction when the table is full, and with the path fix the record dies with its paths anyway — but it is the same lesson the broadcast fix records about `last_updated`, so it is worth a look if table-exhaustion is revisited.

### Consequence

Dropping to **P2** and removing `needs-design`: no wire-format change, no per-hop signature, and it does not touch the embedded wall-clock question that blocks §2. `attack_ogm_seqno_highwater_jam` should also be re-measured — I expect its window is shorter than `6 × i_max` and it baselined a self-healing condition as a permanent GAP.

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-06.

Fixed on `main` by 69d1211 (`fix(batman): stop a replayed OGM seqno from denying a live originator its route`), merged via 810bf13. Recorded as design 09 §8.11.

`attack_ogm_seqno_highwater_jam` is now HELD in the red-team baseline (`sim/tests/test_red_team.py`). Observability for the correction shipped alongside it as `seqno_resyncs` and `ogm_refloods_suppressed` (793a3a5) — the latter naming the harm this node does to *others* while a high-water is under correction.

---

_Migrated from GitHub issue [#36](https://github.com/benj2468/wayfinder/issues/36), opened by benj2468._
