# 54 — A path budget that survives a lost OGM while Trickle backs off

**Status:** Proposed. Fixes `wf-q7ne`. Nothing here is implemented yet.

**Scope:** `libs/batman` only: how `path_stale` turns a path's learned
interval into a purge budget (`engine.rs`), and the doc comments on
`MAX_MISSED_OGMS` and `blend_interval_ms` that promise more than the code
delivers. **Not touched:** the wire (no packet, TVLV or field changes), the
Trickle timer, `blend_interval_ms`'s peak-hold estimate, the keep-alive and
proof budgets that share `is_stale`, and every crate outside `libs/batman`.

---

## 1. Motivation

A path ages out once it goes `MAX_MISSED_OGMS` (6) × its learned interval
without a refreshing OGM. The learned interval is a peak hold of the gaps
between OGMs heard on that path (`blend_interval_ms`). The comment there says
six "comfortably exceeds Trickle's doubling factor (2), [so] the budget always
covers the next, longer interval as the backoff grows". That covers the *next*
interval, with nothing lost. It does not cover a lost one, and
`MAX_MISSED_OGMS`'s own doc promises "the few-consecutive-misses tolerance of
the former 60 s/10 s timeout".

While a sender backs off from `i_min`, its intervals run I, 2I, 4I, 8I. A
receiver that has heard a few of them has learned about I, so its budget is
about 6I. With one OGM lost, the next arrives after up to 2I + 4I; with two
lost, after up to 14I. The route expires though the link works.

**Measured** (the ml-engineer, in `wf-q7ne`): `BatmanEngine` driven by a real
`TrickleTimer` (1 s to 32 s, the defaults), 2,000 seeds per row, losses
starting after 3 to 6 OGMs heard:

| OGMs lost in a row | route expired | mean time without it |
|---|---|---|
| 0 | 0 | - |
| 1 | 39% | 4.0 s |
| 2 | 87% | 19.0 s |
| 3 | 98% | 39.7 s |

On the docker mesh, a link shaped to 20% loss lost its route 16 s after a node
came back, and pings stopped for 8.7 s. The outage runs until the sender's next
OGM, because only the node that lost the route resets its Trickle timer; the
sender has seen no change and stays backed off, up to `i_max`.

**When it happens.** Only while a path is young. Once the sender has reached
`i_max`, the learned interval is about `i_max` and six of them tolerate four or
five lost OGMs. After a Trickle *reset* the learned interval is still large,
since the peak hold decays by only 1/8 per OGM. So the exposure is a path's
first five or so OGMs: a node that has just come up, come back, or come into
range. That is exactly when an application is waiting for the route to work.

## 2. Goals and non-goals

**Goals**

- A path that loses up to **two** OGMs in a row survives, at any point of the
  sender's backoff.
- A path's budget never gets **shorter** than today, so nothing that survives
  now expires after the change.
- The extra time a dead path is kept is confined to the backoff, and is
  stated (§5.2).
- Receiver-only: an unmodified sender, including a board that cannot be
  upgraded with the hosts, gets the fix.

**Non-goals**

- Shortening the outage *after* a route has expired (a node that loses a route
  asking its neighbours to send again). §8.3 says why it is not done here.
- Changing how loss stretches the learned interval (`wf-227`), or how a dead
  relay's frozen TQ competes in selection (`wf-166`). §5.2 measures how this
  change interacts with `wf-166`.
- The keep-alive budget. Keep-alives use the same `is_stale` rule with
  `MAX_MISSED_KEEPALIVES` (3); whether they have the same flaw is a separate
  question, and their budget's job is to react fast.

## 3. What the budget has to cover

`TrickleTimer` fires once per interval, at a uniform point in `[I/2, I)`
(`trickle.rs`, `jittered`), and doubles the interval up to `i_max` after each
fire. Call the interval the last heard OGM was sent in `I_k`.

- **What the receiver knows.** The last gap it measured, `g`, ran from a fire
  in `I_{k-1} = I_k/2` to one in `I_k`, so `g` lies in `(I_k/2, 1.25 I_k)`.
  The learned interval `est` is at least `g` (it is a peak hold). So
  `I_k < 2 est`.
- **What it has to wait for.** With `L` OGMs lost, the next one heard is the
  fire in `I_{k+L+1}`. The last heard OGM came at least `I_k/2` into `I_k`, and
  the wanted one comes at most at the end of `I_{k+L+1}`. The wait is at most

  `I_k/2 + I_{k+1} + … + I_{k+L+1}`, each term capped at `i_max`,

  and with `I_k < 2 est` that is below

  `ramp(est, L) = est + Σ_{j=1}^{L+1} min(2 est · 2^j, i_max)`.

## 4. Design

### 4.1 The rule

```
budget(path) = max(MAX_MISSED_OGMS × est,  ramp(est, MAX_LOST_OGMS))
```

with `MAX_LOST_OGMS = 2`, a new `pub const` in `lib.rs` next to
`MAX_MISSED_OGMS`, and `i_max` taken as `seed_interval_ms()`, the largest
`i_max` configured on any of this node's interfaces. A path with no learned
interval yet (`est == 0`) keeps today's seeded budget,
`MAX_MISSED_OGMS × seed`, which already spans six `i_max`.

The `max` is what makes the budget never shorter than today. At `i_max`,
`ramp` is about `est + 3 i_max`, below `6 est` whenever `est` is above
0.6 `i_max`, which the peak hold keeps it at in practice (the §5.2 rows for 8
to 12 OGMs heard are identical to today's). On the ramp, the new term rules.

`ramp` is at most three `min`/multiply terms on `u32` milliseconds, with
saturating arithmetic like the rest of `is_stale`. It needs no new state:
`est` and `seed_ms` are already in hand where `path_stale` is called.

### 4.2 Where it goes

`path_stale` computes the budget and `is_stale` compares it, so `is_stale`
takes a budget in milliseconds instead of a multiplier, and `keepalive_missed`
computes its own as `MAX_MISSED_KEEPALIVES × expected`, as today. This keeps
the keep-alive budget unchanged by construction (non-goal), rather than by a
flag.

Every caller of `path_stale` gets the rule: `next_hop`,
`next_hop_unproven_ok` and `purge_stale`. That matters: `next_hop` must agree
with what `purge_stale` evicts, and with what a management read of the
selected path reports (the routing rule that what the router reports is what
it does).

### 4.3 Docs

`MAX_MISSED_OGMS`'s doc and `blend_interval_ms`'s doc are corrected to say
what six intervals cover (the steady state) and point at `MAX_LOST_OGMS` for
the ramp.

## 5. Correctness and edge cases

### 5.1 What it buys

A Monte Carlo of the same model (`TrickleTimer`'s fire window and doubling,
1 s to 32 s, `blend_interval_ms`'s peak hold; 4,000 seeds per row; the losses
start after `h` OGMs heard). It reads a little below the engine-driven numbers
in §1 (28% and 65% over `h` = 3 to 6, against 39% and 87%), so it is for
comparing rules, not a replacement for the engine test.

Share of routes that expire:

| OGMs heard | lost | today | `L = 1` | `L = 2` (proposed) |
|---|---|---|---|---|
| 3 | 1 | 51% | 0 | 0 |
| 3 | 2 | 100% | 65% | 0 |
| 4 | 1 | 50% | 0 | 0 |
| 4 | 2 | 100% | 83% | 0 |
| 5 | 1 | 10% | 0 | 0 |
| 5 | 2 | 63% | 63% | 0 |
| 6 | 2 | 0.9% | 0.9% | 0 |
| 8 to 12 | 1 or 2 | 0 | 0 | 0 |

### 5.2 What it costs: dead paths kept longer

A longer budget keeps a dead path for longer. That is `wf-166`'s problem: a
dead relay's frozen TQ keeps winning selection until its path ages out. Mean
time a path is kept after its neighbour dies, by how many OGMs it had heard:

| OGMs heard | today | `L = 1` | `L = 2` |
|---|---|---|---|
| 3 | 21 s | 45 s | 77 s |
| 4 | 42 s | 66 s | 98 s |
| 5 | 85 s | 87 s | 110 s |
| 6 | 168 s | 168 s | 168 s |
| 8 to 12 | 209 s | 209 s | 209 s |

The cost is confined to a path's first five OGMs (about 30 s of its life at
the default bounds), and even there it stays below what every mature path
already gets. Today's short budget on a young path is not a feature anyone
relies on: it is an accident of having learned a small interval, and it is
the same accident that drops the working route. Keep-alives, where a link
runs them, still deprioritise a dead direct neighbour within three of their
intervals, whatever the path budget.

**Recommendation: `L = 2`.** `L = 1` still loses most young routes to two
lost OGMs, which on a 20% loss link happens on one OGM in twenty-five, and the
added retention of `L = 2` over `L = 1` (about 30 s, on young paths only) is
smaller than what a mature path has today.

### 5.3 Edge cases

- **No interface configured** (most of `engine_tests.rs`): `seed_ms` is
  `DEFAULT_OGM_INTERVAL` (1 s), so `ramp` is at most `est + 3 s`, the `max`
  picks the old term for any `est` of 1 s or more, and existing tests keep
  their meaning.
- **Sender with a larger `i_max` than ours.** `ramp` caps the doubling too
  early and underestimates, but the `max` falls back to today's term, so it is
  never worse than today. A mixed-config mesh learns the sender's real
  interval once it gets there, as today.
- **Sender with a smaller `i_max`.** `ramp` overestimates the wait, which can
  only lengthen a young path's budget, up to the §5.2 numbers.
- **Multi-interface bursts.** Unchanged: the peak hold already ignores the
  short intra-burst gaps, and `ramp` reads the same `est`.
- **Overflow.** `2 est · 2^j` with `j ≤ 3` is `16 est`; compute in `u64` or
  saturate, and clamp the sum to `u32::MAX`, as `is_stale` does today.

## 6. Migration and security

No wire change, so mixed versions need nothing: an old node keeps today's
budget, a new one survives lost OGMs from old and new senders alike.

Security: an attacker who can drop frames on a link could already make a path
expire; this makes that need three drops in a row instead of one on a young
path. An attacker who can *inject* OGMs gains nothing new: the budget only
decides how long a path heard earlier stays, and admission (seqno, auth,
symmetry) is unchanged. The longer retention of a young dead path is the same
exposure `wf-166` describes, bounded by §5.2.

## 7. Observability

No new metric. The visible effect is fewer route losses on young paths, which
`purge_stale`'s topology-change latch and the alarm board already show. A
per-path "budget remaining" would let an operator see how close a route is to
expiring; that is a separate feature (it touches the management API) and is
not proposed here.

## 8. Alternatives considered

### 8.1 Raise `MAX_MISSED_OGMS`

Surviving two lost OGMs at the start of the ramp needs about 14 intervals,
which would also hold every mature dead path for 14 × `i_max` (7.5 minutes at
the defaults) rather than 6. It spends the cost everywhere to fix a problem
confined to the ramp. Rejected.

### 8.2 The sender advertises its current interval

An OGM could carry the sender's current interval and `i_max` (two 4-bit
exponents fit the header's `reserved` byte), and the receiver would compute
the exact wait. It is the most precise budget, but it is a wire change: it
needs a design for what an old node puts in that byte and how a relay treats
it, and it gives nothing until both ends are upgraded, which on the boards
may be never. §3's bound needs no sender cooperation and leaves at most the
§5.2 slack. Worth revisiting if that slack is ever measured to matter.

### 8.3 Ask for an OGM when a route is lost

A node that loses a route could ask its neighbours to send again, cutting the
outage from up to `i_max` to a round trip. It does not stop the route being
lost, and it is a new link-local packet type (a wire change). It may be worth
doing for genuinely dead-then-revived links, where this design does not help,
but it does not replace a budget that should not have expired.

### 8.4 Average instead of peak-hold

A lower learned interval makes the problem worse, and `blend_interval_ms`
records why the peak hold exists. Rejected.

## 9. Decisions

1. **`L = 2`** (`MAX_LOST_OGMS`), for the reasons in §5.2.
2. **Cap at this node's largest `i_max`** (`seed_interval_ms`), as the seed
   already assumes, rather than a new per-path or per-neighbour state.
3. **The keep-alive budget is not changed**, and the refactor of `is_stale`
   (§4.2) keeps it unchanged by construction.

## 10. Key files and tests

- `libs/batman/src/lib.rs`: `MAX_MISSED_OGMS` (doc), new `MAX_LOST_OGMS`.
- `libs/batman/src/engine.rs`: `is_stale`, `path_stale`, `keepalive_missed`,
  `blend_interval_ms` (doc), `seed_interval_ms`.
- `libs/batman/src/engine_tests.rs`, `route_expiry` module. The failing tests
  come first, each on the virtual clock with a configured interface (1 s to
  32 s) and a real `TrickleTimer` driving the sender's fire times:
  - one OGM lost after three heard: `next_hop` still answers through the gap
    (red today);
  - two OGMs lost after three heard: same (red today);
  - after three heard and then silence, the path is live at
    `ramp(est, 2)` and gone 1 ms later, so the budget is still finite and
    exactly as specified on the ramp;
  - a path that has reached `i_max`: its budget equals
    `MAX_MISSED_OGMS × est` exactly (pins the steady state);
  - a pure unit test on the budget function: never below
    `MAX_MISSED_OGMS × est`, across `est` from 1 ms to `u32::MAX`.
- Hot path: `path_stale` is called per path in `next_hop`, so the
  implementation PR runs `just bench-alloc` and quotes `just bench-against
  main` for the forwarding benches.
- Cross-compile: `cargo build -p batman --no-default-features --target
  thumbv7em-none-eabihf`. No footprint change is expected: no new state.
