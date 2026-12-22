# Design: let a link's keep-alives say when it has gone quiet

**Status:** Proposed (wf-d2rx). Merging this accepts the recommendations in
§9; the routing-engineer then builds it test-first.

**Scope:** one rule in `LinkQualityTable::best_interface_among`, two fields on
`LinkQualityRecord`, and the call that feeds the table in
`CentralRouter::handle_rx` (`libs/wayfinder`). No wire change. No change to
`libs/batman`: the engine's per-neighbour keep-alive record, `effective_tq` and
next-hop selection stay as they are. No change to the authenticated mesh's
egress, which comes from the next-hop proof (design 52 §4).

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
  link quiet, so traffic moves within about three keep-alive intervals: about
  15 s at the 5 s default instead of 96 s.
- A link where no keep-alive was ever heard behaves exactly as today.
- A link that stays alive is never marked quiet because of keep-alive jitter
  or one lost keep-alive.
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
- otherwise: folds the gap since `last_keepalive` into `keepalive_gap_ms` and
  stamps `last_keepalive`. The fold is the engine's peak hold,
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
ogm_budget = 3 × i_max                         (today's rule)
budget     = min(ogm_budget, 3 × keepalive_gap_ms)   if the row's keep-alives are live
           = ogm_budget                               otherwise
heard      = elapsed(last_heard) ≤ budget
```

where a row's keep-alives are *live* when `keepalive_gap_ms` is neither `0`
nor `u32::MAX` and `elapsed(last_keepalive) ≤ ogm_budget`. The three is
`MAX_MISSED_KEEPALIVES`, the engine's constant for the same question, used
rather than a second literal. Saturating multiplies, as today.

`last_heard` is still any frame. A keep-alive only *shortens* the budget, and
any frame from the neighbour on the link still proves it works.

The liveness condition is what keeps a link that stopped carrying keep-alives
but still carries OGMs from flapping: without it, its learned 5 s gap would
mark it quiet between every pair of 32 s OGMs. With it, once no keep-alive has
arrived for `ogm_budget`, the row is judged by the OGM rule alone, which those
OGMs satisfy. A link that died outright reaches the same verdict both ways,
because nothing has arrived on it at all.

### 3.4 Clearing

`expire_silent` already drops a row silent for a day, to keep its stamp far
from `Millis`'s 24.8-day wrap. A row heard every day through OGMs whose
keep-alives stopped weeks ago would keep a `last_keepalive` that wraps and
reads fresh. So `expire_silent` also resets `keepalive_gap_ms` to `0` on a row
whose `last_keepalive` is a day old. `clear` and `retain_live` need nothing
new.

## 4. What it should measure

On wf-d2rx's second row (`i_max` 32 s, keep-alives every 5 s), the keep-alive
timer fires within `[I/2, I)` of its last fire (`TrickleTimer::on_emit` with
`i_min = i_max`), so a steady gap is below 5 s and the held peak is at most
5 s. The dead link's row goes quiet at most 15 s after the last frame it
carried, and egress is decided at send time, so traffic moves then. Expected
outage: about 15 s against 92 to 96 s. The third row (keep-alives every 1 s)
goes from 23 to 24 s to about 3 s.

One lost keep-alive records a gap of up to 2I, which raises the budget to
about 30 s and decays by an eighth per keep-alive after; it never shortens
it. That is the trade: a lossy link is given longer before it is called
quiet, never less.

## 5. Edge cases

- **The two ends send keep-alives at different rates.** Each row learns the
  neighbour's own rate, so unlike design 52's `i_max` assumption nothing
  flaps.
- **Keep-alives on one link only.** Only that row changes; the other keeps
  today's rule.
- **A neighbour that restarts** keeps its row and its learned gap. Its first
  keep-alive after the restart records a long gap, which only lengthens the
  budget for a while.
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

1. **Three missed keep-alives**, the engine's `MAX_MISSED_KEEPALIVES`, rather
   than a separate constant. One question, one number.
2. **No seeded budget before the second keep-alive.** Until a gap is measured
   the row keeps today's rule. It delays the benefit by one keep-alive
   interval after a link comes up, and needs no assumption about the
   neighbour's rate.
3. **Keep-alives go quiet-only.** They shorten the budget and never lengthen
   it past `3 × i_max`, so turning them on can only make the ranking faster.
4. **Peak hold copied, not exported.** Three lines in `link_quality.rs`
   rather than a new public function in `libs/batman`.

## 10. Follow-ups filed with this doc

- wf-9o5t: `feat(routing): renew a next-hop proof early when its link's
  keep-alives stop`, the authenticated mesh's half.
- wf-rhtj: `feat(api): show each link's keep-alive cadence and whether egress
  counts it as heard`, the management API's half of §7.

## 11. Tests to write first

In `libs/wayfinder/src/link_quality.rs`:

- a row with two keep-alives 5 s apart goes quiet 15 s after the last frame,
  where today it would stay heard until `3 × i_max`;
- a row whose keep-alives stopped but whose OGMs keep arriving every `i_max`
  stays heard throughout;
- a row with one keep-alive and no gap keeps today's rule;
- `expire_silent` forgets a day-old keep-alive cadence.

In `libs/wayfinder-test/src/integration_tests.rs`, next to
`a_quiet_fast_link_gives_way_to_lora_on_an_open_mesh`, using
`slow_and_fast_pair`:

- with keep-alives every 5 s on both machines' fast link
  (`configure_interface_keepalive`, since the harness does not carry
  `tx_keepalive` from config) and `poll_due_keepalive` driven alongside the
  OGM rounds, failing the fast link moves traffic to LoRa within 20 s
  (fails today: 96 s), and restoring it moves traffic back;
- the same pair idle for ten minutes with keep-alives on never sends on LoRa.

## 12. File map

- `libs/wayfinder/src/link_quality.rs`: the two fields, `update`'s new
  argument, the rule in `best_interface_among`, `expire_silent`.
- `libs/wayfinder/src/lib.rs`: the `update` call in `handle_rx` (step 0,
  after `packet_type` is decoded), and `interface_toward`, which passes
  `i_max` already.
- `libs/wayfinder-test/src/integration_tests.rs`: the two scenarios.
