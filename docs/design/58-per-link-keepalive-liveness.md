# Design: let a link's keep-alives say when it has gone quiet

**Status:** Proposed (wf-d2rx). Merging this accepts the recommendations in
§9; the routing-engineer then builds it test-first.

**Scope:** one rule in `LinkQualityTable::best_interface_among`, two fields on
`LinkQualityRecord`, and the call that feeds the table in
`CentralRouter::handle_rx` (`libs/wayfinder`). No wire change. No change to
`libs/batman`: the engine's per-neighbour keep-alive record, `effective_tq` and
next-hop selection stay as they are. The authenticated mesh's egress comes from
the next-hop proof (design 52 §4) and is unchanged, except toward a neighbour
that holds no proof yet: `interface_to_neighbor` falls back to
`interface_toward`, and so to this table and this rule, fed by keep-alives
counted before authentication. That is the exposure every frame already has on
that path (§5, forged keep-alives).

## 1. Motivation

Design 52 made an open mesh send to a neighbour on its fastest link that is
*still heard*, and calls a link quiet once nothing has arrived on it from that
neighbour for three of the interface's `i_max`. At the default 32 s that is
96 s, whatever else the link carries.

wf-d2rx measured what that costs: two nodes, two radios, one radio goes
silent, a frame every 500 ms, the longest time with nothing delivered over
five runs.

| settings | main before #457 | today |
|---|---|---|
| defaults (`i_max` 32 s) | 352 to 392 s | 80 to 96 s |
| `i_max` 32 s, keep-alives every 5 s | 352 to 392 s | 92 to 96 s |
| `i_max` 8 s, keep-alives every 1 s | 84 to 95 s | 23 to 24 s |

An operator who turns keep-alives on gets nothing for them here. Keep-alives
are sent per interface (`configure_interface_keepalive`), but the engine
tracks them per neighbour (`BatmanEngine::keepalive`), and a neighbour still
heard on the good radio is alive. Nothing records that its keep-alives stopped
arriving on the other one, and the egress ranking never asks.

That is the right answer for next-hop selection: the neighbour *is* alive, and
`effective_tq` must not zero its paths. It is the wrong answer for which of
its links to use. The two questions need two records.

## 2. Goals and non-goals

- Where a neighbour sends keep-alives on a link, a few missed ones mark that
  link quiet, so traffic moves within at most six keep-alive intervals: under
  30 s at a 5 s keep-alive interval instead of 96 s (§4 has the arithmetic).
- A link where no keep-alive was ever heard behaves exactly as today.
- A link that stays alive is never marked quiet because of keep-alive jitter
  or up to two lost keep-alives in a row, the engine's and design 52's
  tolerance (§3.3 shows why).
- A neighbour that stops sending keep-alives on a link that still carries
  OGMs costs that link at most one quiet stretch, ending at the next frame it
  carries; it never flaps (§3.4).
- **Not here:** next-hop selection, TQ, the engine's keep-alive table.
- **Not here:** the authenticated mesh. Its interface comes from the proof,
  which a renewal moves within one longest `i_max` (design 52 §4), already a
  third of the open mesh's 96 s. Letting a quiet link trigger an early
  renewal is a separate change to the challenge schedule, which is shared with
  the security-engineer's lane; it is filed as wf-9o5t (§10).
- **Not here:** turning keep-alives on by default. They cost airtime on every
  link, which is the operator's call per link (`tx_keepalive`).

## 3. Design

### 3.1 State

Each `LinkQualityRecord` gains two fields:

```rust
/// When a keep-alive from this neighbour last arrived on this interface.
/// Meaningful only while `keepalive_gap_ms` is non-zero.
pub last_keepalive: Millis,
/// Peak hold of the gaps between this neighbour's keep-alives on this
/// interface. 0: none heard here. u32::MAX: one heard, no gap yet.
pub keepalive_gap_ms: u32,
```

### 3.2 Feeding it

`CentralRouter::handle_rx` already decodes the frame's BATMAN sub-type before
it updates the table (`packet_type`, decoded once for every gate). It passes
`packet_type == Some(BatmanPacketType::Keepalive)` to `update`, which, for a
keep-alive, after the existing work:

- with `keepalive_gap_ms == 0`: sets it to `u32::MAX` and stamps
  `last_keepalive`;
- otherwise, unless the row is overdue (§3.4): folds the gap since
  `last_keepalive` into `keepalive_gap_ms` and stamps `last_keepalive`. The
  fold is the engine's peak hold,
  `max(gap, old × 7/8)`, with `u32::MAX` treated as no prior (the first gap is
  taken as is). The engine's `blend_interval_ms` is private; the table gets
  its own copy of the three lines rather than a new public item in
  `libs/batman` for it.

The update stays where it is: before the demux and before authentication,
like every other write to this table (design 52 §4 explains why that table
cannot outrank a proof). The engine dropping a keep-alive from a neighbour it
has no route to does not matter here, as it does not for any other frame.

### 3.3 The rule

`best_interface_among` computes each row's quiet budget as

```text
ogm_budget = 3 × i_max                                   (today's rule)
ka_budget  = 2 × MAX_MISSED_KEEPALIVES × keepalive_gap_ms
budget     = min(ogm_budget, ka_budget)   if a gap is learned
           = ogm_budget                   otherwise
heard      = elapsed(last_heard) ≤ budget
```

where a gap is *learned* when `keepalive_gap_ms` is neither `0` nor
`u32::MAX`. Saturating multiplies, as today.

`last_heard` is still any frame. A keep-alive only *shortens* the budget, and
any frame from the neighbour on the link still proves it works.

**Why `2 ×`.** The held peak is not the sender's interval `I`. The keep-alive
timer fires uniformly within `[I/2, I)` of its last fire
(`TrickleTimer::on_emit` with `i_min = i_max`, `trickle.rs:94,109`), so a gap
can be as short as `I/2`, and the peak hold can sit anywhere in `[I/2, I)`
after a run of short draws. What the row does know is a bound: every gap is
at least `I/2`, and the held peak is at least the latest gap, so
`I ≤ 2 × keepalive_gap_ms`. The rule budgets `MAX_MISSED_KEEPALIVES` of that
bound, so

```text
ka_budget = 6 × peak ≥ 3 × I > any three consecutive gaps
```

and two keep-alives lost in a row (three gaps of the sender's timer with
nothing between) never trip it, whatever the draws. The example from review at
`I = 5 s`: gaps 3.0, 3.2, 3.1 s hold a peak of about 3.2 s, so the budget is
about 19 s, not 9.6 s; one lost keep-alive with two 4.9 s draws leaves 9.8 s
of silence, inside it, and two lost leave at most 15 s, also inside.

The `MAX_MISSED_KEEPALIVES` is the engine's constant for the same question,
used rather than a second literal. The engine itself budgets `3 × peak`
without the bound, so it has this section's jitter problem for next-hop
selection; that is filed as its own bug (§10), not fixed here.

### 3.4 A neighbour that stops sending keep-alives on a live link

A row is *overdue* when its gap is learned and
`elapsed(last_keepalive) > ka_budget`. Any frame that arrives on an overdue
row, keep-alive or not, forgets the cadence before it is counted: it sets
`keepalive_gap_ms` to `0`, and then, if the frame is a keep-alive, takes the
"none heard" branch of §3.2 (sets `u32::MAX` and stamps `last_keepalive`).
The frame proves the link works, so the missing keep-alives mean the
neighbour stopped sending them here, or more than two were lost in a row;
either way the learned cadence no longer predicts anything, and the row
returns to the OGM rule until two keep-alives teach it a new one.

Walk the case: keep-alives stop at `T`, OGMs keep arriving every `i_max`.
Nothing on the link can tell this from a dead link until it carries
something else, so the row goes quiet at `last_heard + ka_budget`. The first
OGM (or any frame) that arrives once `ka_budget` has passed since the last
keep-alive finds the row overdue and resets it: heard from then on, by the
OGM rule, with no further quiet stretch. An OGM that arrives earlier only
refreshes `last_heard`, and the same thing happens at the next one. So the
link is ranked quiet **once**, for less than one OGM interval (longer only if
OGMs are lost too), never repeatedly. That one stretch is inherent: calling
an unexplained silence quiet is what keep-alives are for. Its cost is traffic
on the slower link for that stretch, the same thing today's rule pays when an
OGM link fails.

The same reset covers a link that died and came back, and a neighbour that
restarted: their first frame after the silence arrives overdue, so the row
relearns the cadence from scratch rather than folding a gap of minutes into
the peak and decaying it over dozens of keep-alives.

This replaces the earlier draft's liveness condition
(`elapsed(last_keepalive) ≤ ogm_budget`), which bounded the flapping to
`3 × i_max` rather than preventing it.

### 3.5 Clearing

`expire_silent` already drops a row silent for a day, to keep its stamp far
from `Millis`'s 24.8-day wrap. A row heard every day through OGMs keeps its
keep-alive stamp fresh or is reset by §3.4 the first time an OGM finds it
overdue, but a learned gap can grow large enough that `ka_budget` saturates
past the wrap. So `expire_silent` also resets `keepalive_gap_ms` to `0` on a
row whose `last_keepalive` is a day old, which costs one comparison and
removes the need to reason about it. `clear` and `retain_live` need nothing
new.

## 4. What it should measure

On wf-d2rx's second row (`i_max` 32 s, keep-alives every 5 s), every gap
lies in `[2.5, 5)` s, so the held peak does too, and `ka_budget` lies in
`[15, 30)` s. With steady draws the peak hold sits near the top of the range
(the largest of the last few draws, decaying an eighth per keep-alive), so
expect about 25 to 30 s. Egress is decided at send time, so traffic moves
when the row goes quiet. Expected outage: under 30 s against 92 to 96 s. The
third row (keep-alives every 1 s) goes from 23 to 24 s to under 6 s.

A lost keep-alive (one or two) records a gap of up to `2I` or `3I`, which
raises the held peak and so the budget, up to `ogm_budget`; it decays by an
eighth per keep-alive after. It never shortens the budget. That is the
trade: a lossy link is given longer before it is called quiet, never less.

## 5. Edge cases

- **The two ends send keep-alives at different rates.** Each row learns the
  neighbour's own rate, so unlike design 52's `i_max` assumption nothing
  flaps.
- **Keep-alives on one link only.** Only that row changes; the other keeps
  today's rule.
- **A neighbour that restarts**, or a link that dies and comes back: the
  first frame after the silence finds the row overdue and resets its cadence
  (§3.4), so it relearns from two keep-alives.
- **A neighbour that turns `tx_keepalive` off on one link while running**:
  that link is ranked quiet once, until its next OGM (§3.4), then judged by
  the OGM rule.
- **Forged keep-alives** (open mesh, where anyone can forge a source): a burst
  of them at a short gap, then silence, can mark a working link quiet for one
  OGM interval and move traffic to a slower link that works. A forger on the
  same medium can already do worse to an open mesh by jamming it. A forged
  frame on a dead link keeps it heard, which is true of any forged frame
  today.
- **A full table.** Eviction is unchanged (and is wf-e7q2's bug, not this
  one's).

## 6. Cost on a board

Eight bytes per link-quality row. On the WL55 relay and the STM32F411, 16 rows
are 128 bytes of statics; on the nRF52840 and ESP boards, 32 rows are 256; the
default profile's 64 rows are 512 bytes and the host profile's 1,024 are 8 KB.
Some of it may land in existing padding. The implementing PR measures the WL55
image before and after and runs `just stack-budget`.

The receive path gains one comparison and, for a keep-alive, a subtraction
and a max. The egress decision gains a comparison per row of the neighbour.
The implementing PR runs `just bench-alloc` and quotes `just bench-against
main` for the receive and forward benches.

## 7. Observability

`LinkQualityRecord` is what `GetLinkQualityTable` serves. The two fields
become readable through `link_quality_records()` at once; carrying them to the
wire and the dashboards (the keep-alive cadence per link, and whether egress
counts the link as heard) is the management API's half, outside the routing
lane, and is filed as wf-rhtj (§10).

## 8. Alternatives

- **Per-interface keep-alives in the engine.** Keying `BatmanEngine::keepalive`
  on `(neighbour, interface)` would also need `effective_tq` to ask "alive on
  any", and moves a per-link question into a table sized by originators. The
  link-quality table already holds one row per `(neighbour, interface)`.
- **This node's own keep-alive interval instead of a learned one.** Four bytes
  per row cheaper (a flag would do), but a neighbour sending more slowly than
  this node expects would flap its link quiet between keep-alives, sending
  traffic to the slow link for nothing.
- **Learn the gap from every frame.** Data bursts would teach a short gap, and
  the idle period after would mark a working link quiet.
- **Shorten `QUIET_INTERVALS`.** Two instead of three takes 96 s to 64 s and
  flaps on one more lost OGM (design 52 §8.2). Keep-alives exist to make this
  fast where an operator is willing to pay for it.
- **Sixteen-bit stamps in coarse units** to halve the cost: the stamp would
  wrap within minutes, which needs more care than the 128 bytes it saves on
  the tightest board.

## 9. Decisions (recommendations)

1. **Three keep-alive intervals of the bound `2 × peak`**: `ka_budget =
   2 × MAX_MISSED_KEEPALIVES × keepalive_gap_ms`. Three is the engine's
   constant rather than a separate one, and the `2 ×` turns the held peak,
   which jitter can put anywhere in `[I/2, I)`, into an upper bound on the
   sender's interval, so two lost keep-alives in a row never trip it (§3.3).
   The alternatives: `3 × peak` (the earlier draft) can trip on one lost
   keep-alive; `4 × peak` forgives exactly one loss and would bring the 5 s
   case to about 20 s, at the price of a false quiet, and so a burst on the
   slow link, on two losses in a row. Matching design 52's and the engine's
   tolerance of two is worth the extra 10 s.
2. **Forget the cadence on an overdue frame** (§3.4) rather than a liveness
   window: a neighbour that stops its keep-alives costs one quiet stretch, not
   one every OGM interval for `3 × i_max`.
3. **No seeded budget before the second keep-alive.** Until a gap is measured
   the row keeps today's rule. It delays the benefit by one keep-alive
   interval after a link comes up, and needs no assumption about the
   neighbour's rate.
4. **Keep-alives go quiet-only.** They shorten the budget and never lengthen
   it past `3 × i_max`, so turning them on can only make the ranking faster.
5. **Peak hold copied, not exported.** Three lines in `link_quality.rs`
   rather than a new public function in `libs/batman`.

## 10. Follow-ups filed with this doc

- wf-9o5t: `feat(routing): renew a next-hop proof early when its link's
  keep-alives stop`, the authenticated mesh's half.
- wf-rhtj: `feat(api): show each link's keep-alive cadence and whether egress
  counts it as heard`, the management API's half of §7.
- wf-djrh: `fix(routing): stop keep-alive jitter making the engine drop a live
  neighbour after one lost keep-alive`, the engine's `3 × peak` budget (§3.3).

## 11. Tests to write first

In `libs/wayfinder/src/link_quality.rs`:

- a row with two keep-alives 5 s apart goes quiet 30 s after the last frame,
  where today it would stay heard until `3 × i_max`;
- jitter and loss: keep-alive gaps 3.0, 3.2, 3.1 s, then silence of 9.8 s (one
  lost) and of 14.9 s (two lost) before the next keep-alive, stay heard
  throughout;
- a row whose keep-alives stopped but whose OGMs keep arriving every `i_max`
  is quiet for one stretch, from `ka_budget` after its last frame until the
  next OGM, and heard at every instant after that OGM for ten more `i_max`;
- a keep-alive arriving after the row went overdue resets the cadence: the row
  keeps today's rule until a second keep-alive, then learns the new gap;
- a row with one keep-alive and no gap keeps today's rule;
- two keep-alives stamped in the same millisecond (a first gap of 0 ms) leave
  the row as if none were heard;
- `expire_silent` forgets a day-old keep-alive cadence.

In `libs/wayfinder-test/src/integration_tests.rs`, next to
`a_quiet_fast_link_gives_way_to_lora_on_an_open_mesh`, using
`slow_and_fast_pair`:

- with keep-alives every 5 s on both machines' fast link
  (`configure_interface_keepalive`, since the harness does not carry
  `tx_keepalive` from config) and `poll_due_keepalive` driven alongside the
  OGM rounds, failing the fast link moves traffic to LoRa within 31 s
  (under `6 × I` plus one 500 ms send; fails today: 96 s), and restoring it
  moves traffic back;
- the same pair idle for ten minutes with keep-alives on never sends on LoRa.

## 12. File map

- `libs/wayfinder/src/link_quality.rs`: the two fields, `update`'s new
  argument, the rule in `best_interface_among`, `expire_silent`.
- `libs/wayfinder/src/lib.rs`: the `update` call in `handle_rx` (step 0,
  after `packet_type` is decoded), and `interface_toward`, which passes
  `i_max` already.
- `libs/wayfinder-test/src/integration_tests.rs`: the two scenarios.
