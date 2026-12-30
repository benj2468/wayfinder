# 73: Say on the wire that a route was given up

**Status:** Proposed. Merging this accepts the recommendations in §9. Nothing
here is built; every number comes from a throwaway router (§10).

**Scope:** the advert a relay passes on and next-hop selection
(`libs/batman`: `wire.rs`, `engine.rs`), then, as a second step, one small
question and answer between neighbours (`libs/wayfinder/src/auth/`,
`wayfinder-driver-core`'s `required_proof`). The Wireshark dissector learns both.
**Not touched:** the OGM header, what an originator signs, TQ and the hop
penalty, any timer, the delivery check itself (design 36), the re-flood bound
(design 47).

Beans: `wf-rjwp` (the bug), `wf-121` (the wormhole it leaves open).

---

## 1. Motivation

A node whose next hop is dead or refused still offers its route, at TQ 0, as a
last resort. A long or poor route reads TQ 0 as well. Neighbours guess which it is
from the hop count (`offered_as_last_resort`): TQ 0 after fewer than 26 hops
means "given up".

**The guess is wrong on ordinary paths.** Over 16 hops, one link that reads 140
out of 255 is enough. The honest route then ranks behind a neighbour that was
caught swallowing data, so an outsider with two radios and no key takes all of
it: **0.5% is delivered**, for as long as she likes, though no honest link loses
anything.

**It can also be forged.** Neither TQ nor the sender of an advert is signed. She
sends the destination's genuine advert as if from the honest neighbour, at TQ 0,
and 42% is delivered.

Both are `GAP` in `sim/scenarios/red_team.py`.

## 2. Goals and non-goals

- **Goal:** a poor route is never taken for one that was given up.
- **Goal:** an outsider cannot make an honest neighbour look as if it gave up.
- **Goal:** no more bytes in an advert. Over BLE a relayed one with a full
  certificate has none to spare (`wire.rs`, `OGM_SIG_GROUPS_LEFT_OUT`).
- **Goal:** nothing changes where nobody attacks: no new loops, no lost delivery.
- **Non-goal:** signing TQ. An outsider can still make an honest neighbour look
  *better* or a little worse than it is (design 09).
- **Non-goal:** a tunnel that carries a quarter of the data or more (design 36's
  floor), or one beside links that lose frames (`wf-7acx`).

## 3. Step 1: the mark

### 3.1 On the wire

Every relay already appends a `PrevSender` record naming its own next hop. Its
`version` byte is 1 today and no receiver reads it. It becomes:

| `version` | meaning |
|---|---|
| 1 | an older relay: it does not say |
| 2 | the route is in good order, whatever its TQ |
| `0x80` + 7 bits | the route was given up, by the node these bits stand for |
| anything else | read as 1 |

The 7 bits are the low bits of the last byte of that node's address. Two nodes may
share them; §3.3 stays safe if they do. An advert with no `PrevSender` comes from
the originator itself and is in good order.

### 3.2 Who writes it

A relay writes, about the path it offers:

1. its own bits, if the next hop is `unfit` (dead or refused);
2. otherwise the mark that path arrived with, if it has one;
3. otherwise, if the copy it is passing on came from a refused neighbour or was
   marked, and the wait for a better one has run out (design 36 §11.1), its own
   bits or that copy's;
4. otherwise version 2.

A marked advert carries TQ 0, as now. A receiver that sees a mark with any other
TQ reads the TQ as 0. `refresh_reflood` works the mark out again when a waiting
advert leaves, by the same rules, as it does the TQ.

### 3.3 Who reads it

`NeighborStats` keeps the mark of the last copy beside `last_ttl`, and
`OriginatorRecord` keeps the one this node last sent beside `advertised_tq` (the
lowest, over several interfaces). Three places use them:

- **`rank`.** "Given up" is the mark, no longer the guess. A marked path whose bits
  are **lower than this node's own** ranks between a path in good order and a
  refused neighbour. Any other marked path ranks behind the refused neighbour, as
  now.
- **`select_path`.** If this node marked the number it last passed on, any path that
  brought that number unmarked is allowed, whatever its TTL: it cannot have been
  built on this node's offer, or it would carry the mark. So is a marked one with
  lower bits. If this node sent the number unmarked, a marked offer of it is not
  allowed.
- **`withhold`.** A marked copy waits for a better one while the route in use is
  neither unfit nor marked.

**For version 1 the guess stays**, so an old relay is read as it is today.

### 3.4 Why lower bits

Nodes that share a relay refuse it together. If each took another's marked offer,
the data would go round. If none does, each keeps sending into the refused
neighbour, even while the other is about to find the way round it. An order
settles it: a node follows only a mark lower than its own and passes *that* mark
on, so along any chain of such choices the marks never rise and each node that
refuses is higher than the mark it follows. A chain back to the first node would
need its bits to be lower than themselves. Equal bits do not count as lower, so a
clash only brings back today's behaviour.

This holds for offers of the same number, like the bound of design 47, and
`select_path` already asks a node with a refused next hop for the newest one.

## 4. Step 2: ask before believing a mark

Step 1 alone does not stop a forger: she writes the mark as well (§6, "forged,
with the mark"). The genuine advert does not undo it, because the destination
numbers its radios from one counter. The number she forges can be one that the
honest route never carries.

So a node whose next hop is refused asks the neighbour itself.

**When.** On an authenticated mesh, a marked copy arrives from a proven neighbour,
for a destination whose next hop in use is refused, and the mark would rank the
path behind that hop. It asks once for each neighbour, destination and number.

**What.** Two new packet types, link-local like the next-hop proof, each 12 bytes
and the 24-byte pairwise trailer:

```
RouteQuestion [type 0x13][version][destination: 6][seqno: 4, big endian]
RouteVouch    [type 0x14][version][destination: 6][seqno: 4, big endian]
```

- The neighbour answers only if it has a next hop for that destination that is
  neither unfit nor marked, and that is not the asker. Otherwise it is silent.
- The asker accepts a `RouteVouch` only for a question it has asked, while the
  path's last number is still that one. It then clears the mark, and ignores
  further marks from that neighbour for that number.
- **Until the answer comes, the mark counts.** No answer, a full queue, or a
  neighbour that does not know the packet all leave today's behaviour.
- `required_proof` classes both as `Tag`. The trailer proves the sender and
  refuses a replay; the number says what the answer is about. No new key, nonce or
  construction.
- At most four questions wait at once. They leave from `poll_challenge`, on the
  interface the neighbour last proved itself on.

**Why not put it in the next-hop challenge?** A question would replace the
outstanding challenge, and a relay that does not know the longer form would not
answer. A forger could then keep an honest neighbour from proving itself.

## 5. Threat model after each step

| attacker | today | step 1 | step 2 |
|---|---|---|---|
| two radios, no key, honest route reads TQ 0 | takes the route for good | caught | caught |
| the same, and forges TQ 0 | 42% delivered | 42%, by writing the mark | about 95% (§6) |
| the same, and strips a genuine mark | - | as forging a TQ of 200 today | the same |
| the same, and writes a low mark to make nodes follow each other | - | no loop seen (§6) | the same |
| a member that lies about its own route | loses or attracts traffic, as with TQ | the same | the same |

- An outsider cannot answer a question: she has no pairwise key. She can delay or
  jam one, which costs the honest route that number, as today.
- She can cause questions: one for each number of a destination and each of its at
  most four paths, and only at a node that is refusing a neighbour.
- A vouch can be up to one number out of date if the neighbour loses its own route
  just after it. So can any advert.

## 6. What it does

10 seeds of 300 s, adverts at most 2 s apart. "Now" is `main` at `a6d0462b` with #643.
"Held" is the share of the time the tunnel has the route. The step 1 columns are
the mark alone, and the mark with the order of §3.4.

| under attack | | now | mark | mark and order |
|---|---|---|---|---|
| 16 hops, last link 140 (8 seeds) | delivered | 0.5% | 95.1% | 95.1% |
| 10 hops, last link 80 | delivered | 0.3% | 95.4% | not run |
| 22 hops, last link 200 | delivered | 0.3% | 95.0% | not run |
| both radios hear two members, 12 hops (8 seeds) | delivered | 68.6% | 68.6% | **78.5%** |
| | held | 24% | 24% | **12%** |
| 60 tunnels of random shape | delivered | 75.4% | 75.4% | **78.7%** |
| links lose 20%, two members hear it | delivered | 32.3% | 32.3% | **35.4%** |
| | held | 16% | 16% | **6%** |
| links lose 20%, one member hears it | delivered | 37.9% | 37.9% | 37.9% |
| 4 hops, nothing special (8 seeds) | delivered | 95.7% | 95.7% | 95.7% |
| forged, TQ alone | delivered | 41.8% | 96.8% | not run |
| **forged, with the mark** | delivered | 41.8% | **41.8%** | not run |

| nobody attacks | | now | mark | mark and order |
|---|---|---|---|---|
| three nodes share a relay, down 5 s in 60 | delivered / sent | 90.4% / 1.96 | the same | 90.4% / 1.98 |
| five nodes, the same | delivered / sent | 90.8% / 2.35 | the same | 90.8% / 2.36 |
| three nodes, down 30 s, adverts up to 32 s apart | delivered / sent | 95.3% / 1.95 | the same | 95.3% / 1.98 |
| one node has the only way on, down 5 s in 60 | delivered / sent | 90.3% / 2.55 | the same | the same |
| the same, 70% loss instead | delivered / sent | 7.7% / 0.78 | the same | the same |

"Sent" is transmissions for each packet, which is what a loop raises. No packet
took more than 10 hops in any run of the second table.

**An outsider beside three nodes that share a relay** gains nothing by forging
offers from each of them at TQ 200, stripping marks, or writing the lowest mark
there is: 2.03 to 2.04 sent, the same with and without the mark, and no loop.

**Step 2 was not built.** The trial stood in for the answer with a copy that
clears the mark 50 ms or 500 ms after the forged one. Delivered: **94.9%** and
69.5%. So what is lost is the time to an answer out of the time between adverts:
500 ms is a quarter of the 2 s used here, and 1.6% of the default 32 s.

## 7. What it costs

- **Advert size:** nothing.
- **RAM:** the trial adds 16 B for each originator, so a board's router goes from
  17,032 to 17,352 B. The marks are 5 of those 16; the rest is alignment, and
  holds step 2's "asked" flag.
- **Flash: not measured.** #643 leaves the WL55 about 900 B under its budget. The
  guess has to stay for older relays, so nothing is saved. Each PR states the
  figure.
- **Step 2's airtime:** two 50-byte frames with the link header, only while a node
  refuses its next hop and a neighbour says it gave up.

## 8. Alternatives considered

- **A bit in the OGM's `flags`.** Taken: `flags` and `reserved` hold the revocation
  hash, and the originator signs them.
- **A low TTL on a given-up offer.** Nodes more than that many hops behind a refused
  link lose their route.
- **Name the node in full.** Six more bytes, which BLE does not have. A clash of
  the 7 bits costs nothing but §3.4's gain for that pair.
- **Follow a mark by any other node.** 79.8% on the random tunnels, against 78.7%.
  But three nodes that share a relay then deliver 88.9%, against 90.4%, with nobody
  attacking.
- **The mark alone, without the order.** Enough for `wf-rjwp`'s first case. The
  order needs the 7 bits on the wire from the start, and at least halves the time
  that a tunnel heard by two members holds the route (§6).
- **Believe a mark only when two numbers in a row carry it.** Nodes that share a
  relay would act on old offers for one more round, up to 32 s, which is the loop
  design 36 §11.3 measured.
- **Sign the mark, or tag it for each neighbour.** 64 bytes, or 16 for each
  neighbour, in every marked advert, whether or not anybody needs it. The question
  is asked only where the answer matters.

## 9. Decisions

1. **Carry the mark in `PrevSender`'s `version`** (§3.1). *Recommended:* yes. It is
   the only place that costs no bytes.
2. **Include the order of §3.4.** *Recommended:* yes, in step 1.
3. **Build step 2.** *Recommended:* yes, after step 1. Without it the forger keeps
   what she has today, and step 1 gives her nothing more.
4. **Believe a mark until it is answered** (§4). *Recommended:* yes. The other way
   round, honest nodes that share a relay could loop until each answer came.
5. **Drop the guess for version 1 later.** *Recommended:* keep it until every
   node's firmware writes version 2. Removing it is a separate change.

## 10. For whoever builds it

**Step 1** is one PR in the routing-engineer's lane and closes `wf-rjwp`'s first
case. Build it after #643, which rewrites the same functions. #652 adds fields to
the same `rank`, and the two have not been tried together.

- `libs/batman/src/wire.rs`: the versions, a reader, and `stamp_prev_sender`
  taking the mark. Read the record by walking the tail. The trial first read the
  last ten bytes, and took random signature bytes for a mark about once in 500
  adverts.
- `libs/batman/src/engine.rs`: `rank`, `select_path`, `withhold`, `handle_rx`,
  `refresh_reflood`, `note_reflooded`. `libs/batman/fuzz`: `find_tvlv`.
- `libs/wayfinder-shark/wayfinder.lua`: show the mark.
- Tests first: a TQ 0 path of 16 hops in version 2 beats a refused next hop; the
  same path in version 1 does not; a mark survives a relay whose own next hop is
  good; of three nodes that refuse one relay, only the lowest keeps it; equal bits
  do not yield. Four tests in `engine.rs` spell "given up" as TQ 0 without a mark
  and need one: `a_refused_next_hop_does_not_yield_to_a_last_resort`,
  `a_route_given_up_does_not_stand_in_for_a_better_one`,
  `a_number_two_neighbours_gave_up_counts_once` and
  `repeated_copies_of_a_number_count_once`.
- `red_team.py`: `attack_wormhole_beside_a_medium_path` turns `HELD`. **Make
  `_forge_a_route_given_up` write the mark**, or it turns `HELD` for the wrong
  reason. `attack_wormhole_joins_the_honest_way_twice` improves and stays `GAP`,
  so `wf-121` stays open for it.

**Step 2** is one PR in the security-engineer's lane, `wf-3vay`.

- `libs/wayfinder/src/auth/`: one file for the exchange, with its tests.
  `wayfinder-driver-core`: `required_proof`. `libs/batman`: the two types, which
  route to question about, and clearing a mark.
- Tests first: a vouch nobody asked for changes nothing; nor does one for another
  number or destination, or one with a bad tag; a neighbour whose route runs
  through the asker stays silent; a further mark for a vouched number is ignored. A
  fuzz target for both parsers.
- `red_team.py`: `attack_wormhole_forges_a_route_given_up` turns `HELD`.

**To repeat the measurements:** branch `agent/security/given-up-mark-measure`
(not for merging), `uv run python wf-rjwp/run.py CASE VARIANT SEEDS`. Variant 0 is
the router without the mark, 1 the mark, 5 the mark with the order, 9 following
any other node's mark.
