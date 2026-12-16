---
# wf-38
title: 'feat(metrics): surface broadcast dedup evictions, refusals and resyncs'
status: completed
type: feature
tags:
    - 'area::routing'
    - 'effort::S'
created_at: 2026-09-28T04:41:54Z
updated_at: 2026-10-18T23:21:07Z
---

> Imported from GitLab wf-36, opened 2026-08-28.

Fallout from the review of GitLab !152 (issue wf-31). That MR added three new
drop/mutation classes to the broadcast receive path and **zero** observability
for them, which the root `CLAUDE.md`'s "metrics are first-class" rule asks for
directly.

## What an operator sees today, on a node whose broadcasts are being suppressed

- `broadcast_dedup_occupancy` (`libs/wayfinder/src/lib.rs`) — and nothing else.
  Worse, nothing ever ages an entry out, so the gauge saturates on first
  contact and stays pinned. It cannot distinguish a healthy busy mesh from one
  under a ghost-orig flood from one attacked an hour ago. (GitLab !152 corrected its
  doc comment, which still claimed the pre-eviction "further originators are
  dropped once full" behaviour, but the gauge itself is still weak.)
- Three `trace!` lines, off by default. In the sharpest attack the only one
  that fires is the generic not-admitted drop — textually indistinguishable
  from the entirely benign second-path arrival that dedup exists to drop.

So the attack is invisible even with trace on.

## Proposed

Counters/estimators on `CentralRouter` (the `no_std` core, per CLAUDE.md — not
the driver), following `relay_oversize_drops` and `untaggable_drop_rate`:

- `broadcast_dedup_evictions` (counter) — the "table is being churned" signal.
- `broadcast_seqno_refusal_rate` (`RateEstimator`) — a bounded here-and-now
  signal, which CLAUDE.md prefers to a monotonic total.
- `broadcast_seqno_resyncs` (counter) — a resync is a security-relevant state
  change and should be countable without turning on debug logging.

Wire end to end with the `add-metric` skill (proto → service → `RouterAdapter`
→ client → TUI Metrics tab → smoke test).

Worth considering alongside: a per-originator "broadcasts refused since the
last advance" signal is the one that actually catches a suppressed member, and
is the natural detector for a `libs/wayfinder-alarm` alarm.

## Why not in GitLab !152

That MR is a security fix that already grew well past its first cut; this is a
separate deliverable with its own six-layer path and its own review surface.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-06.

**Partially shipped — rescoping, not closing.** 793a3a5 (`feat(metrics): surface the three faults design 09's fixes left invisible`) landed one of the three metrics proposed here:

- ✅ `broadcast_seqno_resyncs` → shipped as `seqno_resyncs` (field 20). Deliberately covers *both* the flooded-broadcast dedup high-water and an originator's OGM high-water in one counter, rather than the broadcast-only signal proposed here.
- ❌ `broadcast_dedup_evictions` — not implemented. No proto field; `broadcast_dedup` (`TableOccupancy`, field 4) is still the only dedup-table signal, and it is the saturating gauge this issue calls out as weak.
- ❌ `broadcast_seqno_refusal_rate` (`RateEstimator`) — not implemented. `ogm_refloods_suppressed` (field 21) is adjacent but is the *OGM re-flood* refusal, not the broadcast admission refusal.

So the remaining scope is the two counters above, plus the still-open question at the bottom of the description: a per-originator "broadcasts refused since the last advance" signal, which is the one that actually catches a suppressed member and is the natural detector for a `libs/wayfinder-alarm` alarm.

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-12.

Partial status, so this stays open — two of the three counters shipped with other work, and the two hardest ones did not.

**Shipped** (in the seqno-correction work, `wayfinder.proto:2030-2060`):
- `seqno_resyncs = 20` — the issue's `broadcast_seqno_resyncs`, generalised to cover both the broadcast dedup high-water and an originator's OGM high-water. A count rather than a rate, for the reason the field comment gives: a correction cannot fire more often than a 30-second protection window, so a smoothed rate would read zero at nearly every poll.
- `ogm_refloods_suppressed = 21` — not asked for here, and the one figure that names a harm this node does to *others*: while climbing, it still routes to a member but stops passing that member's OGMs on, so everything behind it loses the route with nothing local to explain it.

**Still missing**, which is the part of this issue that matters:
- `broadcast_dedup_evictions` — no counter anywhere (`grep` finds only `broadcast_dedup_eviction_key_tracks_advances_not_arrivals` in `libs/batman/src/engine.rs:4375`, a test of the key, not a metric). This is the "table is being churned" signal.
- `broadcast_seqno_refusal_rate` — no `RateEstimator`.
- `broadcast_dedup` is still a bare `TableOccupancy` (`wayfinder.proto:1957`), so the original complaint stands: the gauge saturates on first contact and cannot distinguish a healthy busy mesh from one under a ghost-orig flood.

So the attack this issue describes is still invisible. The per-originator "broadcasts refused since the last advance" signal — the one that actually catches a suppressed member, and the natural detector for a `wayfinder-alarm` alarm — is also unbuilt.

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-26.

Taking the `broadcast_dedup_evictions` counter from the remaining scope on branch `bjc/broadcast-dedup-evictions`. The refusal rate and the per-originator suppression signal stay open here.

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-27.

Taking the broadcast seqno refusal signal on branch `bjc/broadcast-seqno-refusals`. It counts only broadcasts refused as *out of band* against the dedup high-water (a resync watch opening/continuing, or a resync that did not admit the frame) — never exact duplicates or in-tolerance stragglers, which are benign second-path arrivals and would drown the signal. The per-originator suppression signal / alarm stays open here.

### benj2468 — 2026-10-18

Shipped in bc4cd2a8 (feat(metrics): surface broadcast dedup evictions end to end): `broadcast_dedup_evictions` and `broadcast_seqno_refusals` run from the router through the proto, `RouterAdapter`, client and TUI, beside the earlier `seqno_resyncs`. The optional per-originator "refused since last advance" alarm was never built; open a separate issue if it's wanted.

---

_Migrated from GitHub issue [#38](https://github.com/benj2468/wayfinder/issues/38), opened by benj2468._
