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
first six OGMs (about 25 s at the default bounds): a node that has just come
up, come back, or come into range. That is exactly when an application is waiting for the route to work.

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
  `MAX_MISSED_KEEPALIVES` (3), but they do not have this flaw: an interface's
  keep-alive timer is a `TrickleTimer` with `i_min == i_max`
  (`configure_interface_keepalive`), so its interval never doubles and there
  is no backoff for the budget to fall behind.

## 3. What the budget has to cover

`TrickleTimer::on_emit` (`trickle.rs`) schedules the next fire at
`now + jittered(I)`, uniform in `[I/2, I)`, and then doubles `I` up to
`i_max`. There are no interval boundaries: the gap between two consecutive
fires *is* `jittered(I)` for the interval current at the first of them. So a
sender's gaps run `U[0.5, 1)`, `U[1, 2)`, `U[2, 4)`, … seconds at the default
bounds, each `I` capped at `i_max`.

- **What the receiver knows.** The last gap it measured, `g`, was drawn from
  `[J/2, J)` for some interval `J`. The learned interval `est` is at least `g`
  (it is a peak hold), so `J ≤ 2g ≤ 2 est`.
- **What it has to wait for.** The gaps after that one are drawn below `2J`,
  `4J`, `8J`, …, each capped at `i_max`. With `L` OGMs lost the wanted one is
  `L + 1` gaps after the last one heard, so the wait is below

  `Σ_{j=1}^{L+1} min(J · 2^j, i_max) ≤ ramp(est, L) = Σ_{j=1}^{L+1} min(2 est · 2^j, i_max)`.

The bound is reached only if the last measured gap sat at the very bottom of
its window and every following gap at the very top of its own, so in practice
it has slack (§5.1 measures it).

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

The `max` is what makes the budget never shorter than today. It also leaves
mature paths unchanged *by construction*: once the sender is at `i_max`, every
gap is at least `i_max/2`, so `est ≥ i_max/2` and `6 est ≥ 3 i_max ≥ ramp`.
On the ramp, the new term rules.

**No leading `est` term.** An earlier draft added `est` in front of the sum,
from a residue of the previous interval that the RFC 6206 timer has and
`TrickleTimer` does not (§3). It is not kept as margin either. The only thing
the bound does not model is delivery jitter, which shrinks a measured gap
below the true one. With every OGM delayed by a uniform 0 to 200 ms (far more
than a LoRa or 802.15.4 hop varies by), the rule without the term lets 0.04% of
young routes expire on two lost OGMs, 8 in 20,000, all with only three OGMs
heard; with the term, 0.01%. That 0.03% is not worth what the term costs: it
lengthens every young path's retention by 1.5 to 12 s (§5.2), and at `i_max`
it can make `ramp` exceed `6 est`, so mature budgets would move too (152.4 s
against 151.9 s after eight OGMs).

`ramp` is at most three `min`/multiply terms on `u32` milliseconds, using
saturating arithmetic (`saturating_mul`, `saturating_add`) like the rest of
`is_stale`; each term is capped at `i_max` before the sum, so no wider type is
needed. It needs no new state: `est` and `seed_ms` are already in hand where
`path_stale` is called.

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

**How these numbers were produced.** `design_54_tables`, an `#[ignore]`d test
in `engine_tests.rs`'s `route_expiry` module, committed with this doc:

```
cargo nextest run -p batman --release --run-ignored only design_54_tables --no-capture
```

Per seed (20,000 per row), a real `TrickleTimer` (1 s to 32 s) produces the
sender's fire times through `on_emit`; the first `h` are fed to a real
`BatmanEngine` with an interface configured at the same bounds, the next `L`
are dropped, and the one after must find the path alive. Today's column is the
engine's own `next_hop` verdict, and the harness asserts that it agrees with
`6 est` on every seed. The proposed columns apply the §4.1 rule to the
`interval_estimate_ms` the engine learned. Averaged over `h` = 3 to 6, today's
column gives 39% for one lost OGM and 87% for two, the numbers `wf-q7ne`
measured, so this is the engine-driven model of §1, not a re-implementation.

Share of routes that expire:

| OGMs heard (`h`) | lost | today | `L = 1` | `L = 2` (proposed) |
|---|---|---|---|---|
| 3 | 1 | 50% | 0 | 0 |
| 3 | 2 | 100% | 74% | 0 |
| 4 | 1 | 50% | 0 | 0 |
| 4 | 2 | 100% | 73% | 0 |
| 5 | 1 | 50% | 0 | 0 |
| 5 | 2 | 99.6% | 68% | 0 |
| 6 | 1 | 5.5% | 0 | 0 |
| 6 | 2 | 50% | 46% | 0 |
| 8, 10, 12 | 1 or 2 | 0 | 0 | 0 |

With 0 to 200 ms of delivery jitter added, every cell is the same to within
0.1 points except `h = 3`, two lost, `L = 2`: 0.04% (§4.1).

### 5.2 What it costs: dead paths kept longer

A longer budget keeps a dead path for longer. That is `wf-166`'s problem: a
dead relay's frozen TQ keeps winning selection until its path ages out. Mean
time a path is kept after its neighbour dies, by how many OGMs it had heard
(the same harness; the budget at that point):

| OGMs heard | today | `L = 1` | `L = 2` (proposed) | `L = 2` with a leading `est` |
|---|---|---|---|---|
| 3 | 9 s | 18 s | 42 s | 44 s |
| 4 | 18 s | 36 s | 68 s | 71 s |
| 5 | 36 s | 56 s | 88 s | 94 s |
| 6 | 72 s | 75 s | 96 s | 108 s |
| 8 | 152 s | 152 s | 152 s | 152.4 s |
| 10, 12 | 153 s | 153 s | 153 s | 153 s |

The cost is confined to a path's first six OGMs (about 25 s of its life at
the default bounds), and even there it stays below the 152 to 153 s every
mature path already gets. Today's short budget on a young path is not a
feature anyone relies on: it is an accident of having learned a small
interval, and it is the same accident that drops the working route.
Keep-alives, where a link runs them, still deprioritise a dead direct
neighbour within three of their intervals, whatever the path budget.

**Recommendation: `L = 2`.** `L = 1` still loses most young routes to two
lost OGMs, which on a 20% loss link happens on one OGM in twenty-five, and the
added retention of `L = 2` over `L = 1` (21 to 32 s, on young paths only) is
smaller than what a mature path has today.

### 5.3 Edge cases

- **No interface configured** (most of `engine_tests.rs`): `seed_ms` is
  `DEFAULT_OGM_INTERVAL` (1 s), so `ramp` is at most 3 s, the `max` picks the
  old term for any `est` of 0.5 s or more, and existing tests keep their
  meaning.
- **Sender with a larger `i_max` than ours.** `ramp` caps the doubling too
  early and underestimates, but the `max` falls back to today's term, so it is
  never worse than today. A mixed-config mesh learns the sender's real
  interval once it gets there, as today.
- **Sender with a smaller `i_max`.** `ramp` overestimates the wait, which can
  only lengthen a young path's budget, up to the §5.2 numbers.
- **Multi-interface bursts.** Unchanged: the peak hold already ignores the
  short intra-burst gaps, and `ramp` reads the same `est`.
- **Overflow.** `2 est · 2^j` with `j ≤ 3` is `16 est`. Saturate: each term
  is `est.saturating_mul(2 << j).min(i_max)` and the sum uses
  `saturating_add`, so it stays in `u32` and is finite, as `is_stale` is
  today. The pure unit test in §10 covers `est` up to `u32::MAX`.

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
   (§4.2) keeps it unchanged by construction. Keep-alive timers do not back
   off (§2), so they do not need the fix.
4. **`ramp` has no leading `est` term** (§4.1): the timer has no residue for
   it to cover, and as margin against delivery jitter it buys 0.03% at the
   cost of longer young retention and moving mature budgets.
5. **Saturating `u32` arithmetic** for `ramp` (§5.3), not a `u64` widening.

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
  - `design_54_tables` (§5.1) gains the proposed rule as the engine's own
    verdict, and its "today" assertion becomes "the engine agrees with
    §4.1's rule", so the tables stay reproducible after the change;
  - a path that has reached `i_max`: its budget equals
    `MAX_MISSED_OGMS × est` exactly (pins the steady state);
  - a pure unit test on the budget function: never below
    `MAX_MISSED_OGMS × est`, across `est` from 1 ms to `u32::MAX`.
- Hot path: `path_stale` is called per path in `next_hop`, so the
  implementation PR runs `just bench-alloc` and quotes `just bench-against
  main` for the forwarding benches.
- Cross-compile: `cargo build -p batman --no-default-features --target
  thumbv7em-none-eabihf`. No footprint change is expected: no new state.
