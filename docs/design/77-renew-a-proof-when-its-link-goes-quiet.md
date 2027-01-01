# 77 — Renew a next-hop proof early when its link's keep-alives stop

**Status:** Proposed. Merging it accepts §7's recommendations, and the
routing-engineer builds §3 against `wf-9o5t`.

**Scope:** when a next-hop proof is renewed. `libs/batman` (the proof table:
one flag in `Proof`, read by `proof_needs_refresh`) and `libs/wayfinder`
(`CentralRouter::poll_challenge` and `next_challenge_after`, and one query on
`LinkQualityTable`). **Not touched:** the wire, the challenge and response
frames and everything in `libs/wayfinder/src/auth/`, where a challenge is sent
(`challenge_covers`, design 52 §4), `poll_due_challenges` and every driver
shell, the keep-alive and Trickle timers, and the open mesh.

---

## 1. Motivation

On an open mesh a link's keep-alives decide when its traffic gives way
(design 62 Part C): with keep-alives every `I`, a dead link loses its traffic
after about `6 × I`. On an authenticated mesh the interface to a neighbour is
the one it last answered a challenge on (design 52 §4), and that changes only
when the proof is renewed, once every longest `i_max`. Part C reaches that
mesh only for a neighbour with no proof yet (design 62 §5, "Authenticated
mesh"). So a node whose operator turned keep-alives on to notice a dead link
quickly gets nothing from them once auth is on: traffic goes into the dead
link until the next renewal.

**Measured.** `slow_and_fast_pair` in `libs/wayfinder-test` (two nodes, a LoRa
link and a fast LAN, default 1 s / 32 s Trickle), keep-alives on the LAN, the
LAN cut at eight moments 4 s apart over the proof cycle, time until
`resolve_route` leaves it (harness stepped every 0.5 s, main at 0482b6d9):

| mesh | keep-alives | seconds to move, the eight cuts | mean |
|---|---|---|---|
| open | 1 s | 6.5 (all eight) | 6.5 |
| open | 5 s | 19.0 20.0 21.0 22.0 23.0 23.5 25.5 26.0 | 22.5 |
| authenticated | 1 s | 2.5 6.5 10.5 14.5 18.5 22.5 26.5 30.5 | 16.5 |
| authenticated | 5 s | 2.5 6.5 10.5 14.5 18.5 22.5 26.5 30.5 | 16.5 |

The authenticated rows do not depend on the keep-alives at all: the move waits
for the renewal, uniformly over one `i_max`. With 1 s keep-alives that is up to
30 s of data sent into a dead link where the open mesh loses 6.5 s of it.

**What is lost without it:** on an authenticated multi-radio node, the
keep-alive setting an operator chose for fast failover does nothing; up to one
`i_max` (32 s by default, longer on a slow schedule) of a neighbour's traffic
is black-holed after each link failure.

## 2. Goals and non-goals

- A proof pinned to a link that Part C would call quiet is renewed then, not at
  the next `i_max`.
- Nothing changes while the proven link is heard, or where no keep-alives run.
- **Not here:** moving traffic *back* to a link that returns (still the next
  regular renewal, as today); where challenges go; keep-alives on by default.

## 3. Design

### 3.1 The rule

A proof is **due for renewal** (`proof_needs_refresh`) also when the link it
was answered on has had its keep-alives stop: that row of the link-quality
table has learned a keep-alive gap, and nothing at all has arrived on it for
that row's keep-alive budget (`2 × MAX_MISSED_KEEPALIVES × keepalive_gap_ms`,
design 62 §5, the same budget `best_interface_among` uses). Only the keep-alive
budget counts, never Part C's `3 × i_max` fallback: that fallback is no sooner
than the regular renewal.

Everything after "due" is today's renewal: the first challenge goes to the
fastest links that carry data, the retry one `i_min` later to every link, with
the existing backoff (`challenge_backoff_ms`). A neighbour that answers on the
slow link moves its traffic there, as design 52 §4 already does at a regular
renewal.

### 3.2 State and where it is computed

- `Proof` (`libs/batman/src/lib.rs`) gains `quiet: bool`. It is `Millis` (4 B),
  `iface: u8` and `refused: bool`, padded to 8 B; the flag fits in the padding,
  so the proof table does not grow. `note_proven` writes a new `Proof` with
  `quiet: false`, which clears it.
- `BatmanEngine::note_proof_link_quiet(neighbor, iface)` sets the flag when
  `iface` is still the proof's interface (a proof answered elsewhere since is
  left alone). `proof_needs_refresh` returns true while it is set.
- The link-quality table is the router's, so the router decides.
  `LinkQualityTable::keepalives_stopped(now, neighbor, iface)` answers the
  §3.1 test for one row. `CentralRouter::poll_challenge`, before it asks for
  candidates, calls `note_proof_link_quiet` for every proven neighbour whose
  proof interface answers yes.
- **Waking.** `CentralRouter::next_challenge_after` also returns the soonest
  moment a proven neighbour's proof interface would become quiet
  (`last_heard + budget`, just past), so a shell that sleeps on it wakes when
  the rule fires rather than at its next unrelated deadline. Cost: one pass
  over the proven neighbours and their link-quality rows per call (16 rows on
  the boards).

### 3.3 Prototype

Built locally on main at 0482b6d9 and not committed (flag, query and the
`poll_challenge` pass; not the wake,
which the harness's 0.5 s steps hide), same table as §1:

| mesh | keep-alives | seconds to move, the eight cuts | mean |
|---|---|---|---|
| authenticated, §3 | 1 s | 2.5 6.5 7.5 7.5 7.5 7.5 7.5 7.5 | 6.75 |
| authenticated, §3 | 5 s | 2.5 6.5 10.5 14.5 18.5 22.0 22.5 24.5 | 15.2 |

With 1 s keep-alives the worst case goes from 30.5 s to 7.5 s: six gaps to
call the link quiet, one wasted challenge on the dead fast link, and the retry
an `i_min` later answered over LoRa. With 5 s keep-alives the budget (30 s) is
close to the renewal period, so only the latest cuts gain. An authenticated
pair with 1 s keep-alives held the LAN for 600 s without a move, and the
`batman`, `wayfinder` and `wayfinder-test` suites (ignored tests included)
passed with the prototype in.

## 4. Correctness and edge cases

- **Keep-alives stop on a working link** (the neighbour turned them off). The
  row looks quiet until the next frame; the renewal's first challenge goes to
  the fastest link, is answered there, and the proof stays. Part C then resets
  that row's gap (design 62 §5), so the rule cannot fire again: one extra
  challenge, once.
- **The neighbour is gone everywhere.** The renewal starts early and backs off
  as today; the proof still lapses after `MAX_MISSED_PROOFS` intervals. The
  extra cost is the backoff's first few attempts arriving sooner, bounded by
  the backoff itself.
- **The flag outlives the answer it asked for?** No: `note_proven` replaces the
  proof. An unanswered renewal leaves it set, which is right, since the proof
  is still due.
- **No flapping.** Once the proof moves, the flag is gone and the new link is
  judged on its own row.
- **Several neighbours quiet at once** (a dead hub link) are each renewed, at
  the rate `poll_challenge` already paces.

## 5. Security

The rule reads the link-quality table, which anyone can write by forging a
source address (design 52 §4). What a forger can do with it:

- **Keep a dead link looking heard**, by sending frames under the neighbour's
  address on it. The rule then does not fire, and the proof renews at the next
  `i_max`: today's behaviour, no worse.
- **Make a working link look quiet**: not by forging, since a forged frame
  only makes a row look *more* heard. Only by jamming it, and then the link is
  down and the move is the fallback working.
- **Steer a challenge**: no. Where a challenge goes is still
  `challenge_covers`, which reads this node's configuration and whether its
  last challenge was answered, never the table.

The proof itself is untouched: the only effect is that a renewal starts
earlier, and a renewal proves the same thing at any time.

## 6. Alternatives considered

- **Drop the proof when its link is quiet.** The neighbour would be unproven
  and carry no data at all until a new answer, and `interface_to_neighbor`
  would fall back to the forgeable table. Worse than waiting.
- **Let the table override the proof's interface while the proven link is
  quiet.** That is what design 52 §4 refuses: a forged frame on an unmeasured
  link would pull traffic there.
- **Renew every proof more often.** It costs challenges on every link all the
  time, and wf-346 measured their airtime on a LoRa hub at up to 18%.
- **Pass a predicate into the engine's candidate and deadline queries** instead
  of a flag. Equivalent, with three signatures changed for it; the flag is one
  byte of padding and one setter.

## 7. Decisions (merging accepts the recommendations)

1. **Build §3.** Recommended: it gives an authenticated mesh the failover its
   keep-alives already buy an open one (worst case 30.5 s → 7.5 s at 1 s
   keep-alives), for no wire change, no footprint and one challenge per
   link failure. The alternative is to record in design 62 §5 that keep-alives
   do not speed failover with auth on.
2. **The flag in `Proof`, set by the router** (§3.2), over a predicate passed
   into the engine (§6). Recommended for the smaller change.
3. **`next_challenge_after` includes the quiet deadline.** Recommended: without
   it a board that sleeps until its next OGM or keep-alive notices up to one of
   its own keep-alive intervals late, and the latency then depends on the
   node's other timers.

## 8. Building it

Test-first, in `libs/wayfinder-test`:

- The §1 measurement as a test: an authenticated `slow_and_fast_pair` with 1 s
  keep-alives on the LAN, the LAN cut at the last phase before a renewal, moves
  to LoRa within 8 s (fails on main at 30.5 s).
- `keepalives_never_move_traffic_off_a_working_link`'s authenticated twin.
- A unit test in `libs/batman`: a quiet flag makes the neighbour a candidate,
  a fresh proof clears it, and a flag for an interface the proof is no longer
  on is ignored.
- A unit test that `next_challenge_after` reports the quiet deadline.

No board change: `Proof` keeps its size (assert it with `size_of`), and
`just stack-budget` is not moved by a flag and one loop. The implementing PR
cross-compiles `batman` and `wayfinder` for `thumbv7em-none-eabihf` and
completes `wf-9o5t`.
