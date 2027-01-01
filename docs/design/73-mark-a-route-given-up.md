# 73: Say on the wire that a route was given up

**Status:** Accepted (#660), with every recommendation in §9. Step 1 is built
(`wf-rjwp`), with the two narrowings in §10.1. Step 2 is built (`wf-3vay`),
with the one widening in §10.2.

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
- **Goal:** nothing is lost where nobody attacks: no less delivered, and no new way
  for a loop of one number to close. That includes a mesh where some relays run older firmware.
- **Non-goal:** signing TQ. An outsider can still make an honest neighbour look
  *better* or a little worse than it is (design 09).
- **Non-goal:** a tunnel that carries a quarter of the data or more (design 36's
  floor), or one beside links that lose frames (`wf-7acx`).

## 3. Step 1: the mark

### 3.1 On the wire

Every relay already appends a record naming its own next hop, type `0x84`,
called `PrevSender` in the code today. It is renamed **`RouteVia`**, because it
will carry the status of the route offered through that hop as well as the hop.
The type number and the layout stay.

**Its header's `version` byte is a route status, not a format version.** It is 1
today and no receiver reads it. It is not the first header `version` used
this way: the `OgmSig` record's already carries a flag, `OGM_SIG_GROUPS_LEFT_OUT`,
written by `leave_groups_out` and read by `groups_left_out` (`libs/batman/src/wire.rs`).
So `RouteVia` is the second record whose `version` is a per-record field. Nobody
"bumps" it: if the record's format ever changes, it gets a new type number. The
doc comment on the type in `wire.rs` says so too (§10). The status becomes:

| status | meaning |
|---|---|
| 1 | it does not say: an older relay, or a newer one that cannot tell |
| 2 | the route is in good order, whatever its TQ |
| `0x80` + 7 bits | the route was given up, by the node these bits stand for |
| anything else | read as 1 |

The 7 bits are the low bits of the last byte of that node's address. Two nodes may
share them; §3.3 stays safe if they do. An advert with no `RouteVia` comes from
the originator itself and is in good order.

### 3.2 Who writes it

A relay writes, about the path it offers, the first of these that fits:

1. **1**, if that path arrived as status 1 and reads TQ 0 here. An older relay
   may have removed a mark from it.
2. **a mark**, if the next hop is `unfit` (dead or refused): its own bits, or the
   mark that path arrived with if that is higher;
3. **the mark that path arrived with**, if it has one;
4. **a mark**, if the copy it is passing on came from a refused neighbour or was
   marked, and the wait for a better one has run out (design 36 §11.1): its own
   bits, or that copy's;
5. **2**, if that path arrived as status 2 and brought this very number;
6. **1** otherwise. A path that brought an older number says nothing about this
   one.

A next hop that is *failing* (design 71, #652) but not refused is not `unfit`, so it
causes no mark.

A marked advert carries TQ 0, as now. A receiver that sees a mark with any other
TQ reads the TQ as 0. `refresh_reflood` works the status out again when a waiting
advert leaves, by the same rules, as it does the TQ.

### 3.3 Who reads it

`NeighborStats` keeps the mark of the last copy beside `last_ttl`, and
`OriginatorRecord` keeps the one this node last sent beside `advertised_tq` (the
lowest, over several interfaces). Three places use them:

- **`rank`.** "Given up" is the mark, no longer the guess. A marked path whose bits
  are **lower than this node's own** ranks between a path in good order and a
  refused neighbour. Any other marked path ranks behind the refused neighbour, as
  now.
- **`select_path`.** This decides which other offers a node may move to after it has
  passed a number on, when they are of that same number:

  | this node sent | status 2 | marked | status 1, TQ 0 | status 1, TQ above 0 |
  |---|---|---|---|---|
  | a mark | yes, whatever its TTL | only if lower than **the mark sent** | no | yes |
  | status 2 | today's bound | no | no | today's bound |
  | status 1 | today's bound | no | today's bound | today's bound |

  "Today's bound" is design 47's on the TQ and design 66's on the TTL. Where a
  node sent different statuses over its interfaces, 2 counts before 1, and 1
  before a mark.
- **`withhold`.** A marked copy waits for a better one while the route in use is
  neither unfit nor marked.

**For status 1 the guess stays**, so an old relay is ranked as it is today.

### 3.4 Why this does not loop

Nodes that share a relay refuse it together. If each took another's marked offer,
the data would go round. If none does, each keeps sending into the refused
neighbour, even while the other is about to find the way round it. An order
settles it: a node follows only a mark lower than its own.

**The claim:** a node's mark is never below that of the hop it uses, and is
strictly above it after a move. Take the offers of one number, and sort them:

- **M**, marked. Whoever sent one uses a hop in M with a mark no higher, or a hop
  in S. After a move the hop's mark is lower, or the hop is in S.
- **S**, status 2, or a TQ above 0. Whoever sent one uses a hop in S, and may move
  only within S.
- **O**, status 1 at TQ 0. Nobody in M or S uses one.

A ring cannot leave M or S and come back. Inside M the marks would have to be lower
than themselves. Inside S and inside O, today's bound holds. Equal bits do not
count as lower, so a clash of the 7 bits only brings back today's behaviour.

**What the claim leaves out**, as the bounds of designs 47 and 66 do today:

- **A node that passes a number on before its own next hop has brought it.** The
  hop's copy may then carry a higher mark, or a lower TTL, than the node sent.
- **Rings over two numbers.** They end when the newer one arrives.
- **A next hop that dies.** The bound is dropped, because no route costs more.

§6 counts what is left: fewer rings of one number than today, in all eight kinds of
mesh tried. Rings over two numbers become more common on short poor paths.

### 3.5 A mesh of old and new relays

Boards and hosts are updated at different times, so this is a normal state.

- **An old relay ignores the status, drops it, and writes 1.** From there on the
  path says nothing, and new relays keep it that way (rules 1 and 6).
- **So one old relay on a path takes the gain away for that path.** With one old
  relay among the 16 hops of §1, 0.4% is delivered, as today. Nothing gets worse.
- **No flag day and no switch.** Old relays accept every status. The gain comes
  path by path, once every relay on one is new.
- **Rolling back** a node makes it an old relay again. Nothing is stored.

**Is this worth keeping while wayfinder is in beta?** It need not stay
wire-compatible with older firmware, so the question is only what a rollout costs,
and a rollout mixes firmware for days: boards are flashed by hand, one at a time.
Three parts, weighed apart:

- **Rule 1 and the "no" for status 1 at TQ 0 in §3.3 stay.** They are one rule
  and 32 B of flash (§7). Without them ("its four changes" in §6) a half-updated
  mesh closes 25% to 80% more rings of one number than with them, and more than
  today in cases 3, 5 and 7, for as long as the rollout lasts. With them it closes
  fewer than today in all four.
- **The guess for status 1 goes sooner** (decision 5). It earns its place only
  while an old relay can be on a path. Nothing promises outside firmware more, so
  it is removed in the first change after every node the team runs has step 1,
  not "once every node anywhere does". Rule 1 and the status 1 column can go in the
  same change. What a receiver then reads status 1 as is settled in that change,
  not here, with §10's loop run for all eight cases: rule 6 still writes status 1
  on ordinary paths, for a path that brought an older number, so reading it as a
  mark with no bits (TQ 0, given up) would refuse at TQ above 0 what the status 1
  column takes today, and no trial covers that.
- **Decision 6 costs nothing.** It is the simple choice: a path through an old
  relay gains nothing, rather than taking rules that would let it gain.

## 4. Step 2: ask before believing a mark

Step 1 alone does not stop a forger: she writes the mark as well (§6, "forged,
with the mark"). The genuine advert does not undo it, because the destination
numbers its radios from one counter. The number she forges can be one that the
honest route never carries.

So a node whose next hop is refused asks the neighbour itself.

**When.** On an authenticated mesh, a proven neighbour's copy arrives for a
destination whose next hop in use is refused, and the copy is marked or is status
1 at TQ 0. The forger can write either. It asks once for each neighbour,
destination and number, and only if status 2 would let it use the path.

**What.** Two new packet types, link-local like the next-hop proof, each 12 bytes
and the 24-byte pairwise trailer:

```
RouteQuestion [type 0x13][version][destination: 6][seqno: 4, big endian]
RouteVouch    [type 0x14][version][destination: 6][seqno: 4, big endian]
```

- The neighbour answers only if the last advert it passed on for that destination
  was status 2 or had a TQ above 0, and its next hop is still neither unfit nor
  marked, and is not the asker. Otherwise it is silent. A neighbour that did give
  the route up is therefore silent, so honest nodes get no new way to loop.
- The asker accepts a `RouteVouch` only for a question it has asked, while the
  path's last number is still that one. It then reads the path as status 2, and
  ignores what further copies of that number from that neighbour say.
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
| the same, and forges TQ 0 | 42% delivered | 42%, by writing the mark or status 1 | 96% on LoRa at SF7 or faster, 74% at SF12, with the default adverts (§6). Not built |
| the same, and strips a genuine mark | - | as forging a TQ of 200 today | the same |
| the same, and writes a low mark to make nodes follow each other | - | no loop seen (§6) | the same |
| a member that lies about its own route | loses or attracts traffic, as with TQ | the same | the same |

- "Caught" holds on a path whose relays are all new (§3.5).
- An outsider cannot answer a question: she has no pairwise key. She can delay or
  jam one, which costs the honest route that number, as today.
- She can cause questions: one for each number of a destination and each of its at
  most four paths, and only at a node that is refusing a neighbour.
- A vouch can be up to one number out of date if the neighbour loses its own route
  just after it. So can any advert.
- A forged mark can make a node ask about a number its neighbour never had. The
  answer is then about an older one, so a loop could last until the next number.
  She can already do that by forging a better TQ.

## 6. What it does

300 s a run, adverts at most 2 s apart, 10 seeds unless said. "Now" is `main` at
`a6d0462b` with #643. "Step 1" is the rules of §3, re-run after the review changed
them. "Held" is the share of the time the tunnel has the route. **Every relay in
these two tables is new.**

| under attack | | now | step 1 |
|---|---|---|---|
| 16 hops, last link 140 | delivered | 0.5% | **94.8%** |
| 10 hops, last link 80 | delivered | 0.3% | **95.4%** |
| 22 hops, last link 200 | delivered | 0.3% | **95.0%** |
| both radios hear two members, 12 hops | delivered | 68.6% | **78.7%** |
| | held | 24% | **12%** |
| 60 tunnels of random shape | delivered | 75.4% | **79%** |
| links lose 20%, two members hear it | delivered | 32.3% | **35.4%** |
| | held | 16% | **6%** |
| links lose 20%, one member hears it | delivered | 37.9% | 37.9% |
| 4 hops, nothing special | delivered | 95.7% | 95.9% |
| forged, TQ alone | delivered | 41.8% | 97.0% |
| **forged, with the mark** | delivered | 41.8% | **41.8%** |

"Now" is 8 seeds for 16 hops, for the 12-hop tunnel and for "nothing special".

| nobody attacks | | now | step 1 |
|---|---|---|---|
| three nodes share a relay, down 5 s in 60 | delivered / sent | 90.4% / 1.96 | 90.4% / 1.98 |
| five nodes, the same | delivered / sent | 90.8% / 2.35 | 90.8% / 2.36 |
| three nodes, down 30 s, adverts up to 32 s apart (step 1: 6 seeds) | delivered / sent | 95.3% / 1.95 | 95.3% / 1.98 |
| one node has the only way on, down 5 s in 60 | delivered / sent | 90.3% / 2.55 | 90.3% / 2.55 |
| the same, 70% loss instead | delivered / sent | 7.7% / 0.78 | 7.7% / 0.78 |

"Sent" is transmissions for each packet, which is what a loop raises. No packet
took more than 10 hops in any run of the second table.

**Old and new relays mixed**, 5 seeds each with one half of the nodes old and then
the other: 16 hops 0.4%, the tunnel heard by two members 68.8%, three nodes that
share a relay 90.4% / 1.96 and 1.97, five nodes 90.8% / 2.37. So it is as today, no
better and no worse. One old relay among the 16 hops (4 seeds each at two places):
0.4%.

**An outsider beside three nodes that share a relay** gains nothing by forging
offers from each of them at TQ 200, writing status 2 over their marks, or writing
the lowest mark there is: 2.03 to 2.04 sent, and no loop.

**Loops, looked for directly.** The runs above rarely lose or cross two adverts,
which is where the loops found in review came from. So 3 to 6 real engines pass
three numbers on in a random order, over random links, and refuse and accept their
next hops at random. That is far rougher than a mesh. "Short" paths have 4 to 23
hops and "long" ones 28 to 45. "Old" means that about 40% of the relays are old, and
"loss" that one copy in five between the engines is lost. `CASE` is the number §10's
command takes. Runs in 100,000 with a ring of next hops whose offers are all of one
number:

| `CASE` | | now | before the review | its four changes | §3 as it stands |
|---|---|---|---|---|---|
| 0 | short, all new | 320 | 415 | 59 | **47** |
| 1 | short, old | 288 | 1,929 | 237 | **189** |
| 2 | short, all new, loss | 132 | 175 | 20 | **19** |
| 3 | short, old, loss | 144 | 1,286 | 154 | **115** |
| 4 | long, all new | 385 | 430 | 296 | **268** |
| 5 | long, old | 374 | 2,695 | 514 | **357** |
| 6 | long, all new, loss | 164 | 175 | 93 | **69** |
| 7 | long, old, loss | 164 | 2,014 | 248 | **137** |

**The last column needs one rule more than the review asked for:** rule 1 of §3.2
with the "no" for status 1 at TQ 0 in §3.3. Without it, an old relay that follows
100's mark hides it from 50, and 100 → 50 → old → 100 closes (rows 3, 5 and 7).

**Rings of any kind, over two numbers too, get more common on short poor paths.**
Share of the same runs, now and with §3:

| | any ring, now | §3 | left at the end of a number, now | §3 |
|---|---|---|---|---|
| 0: short, all new | 7.7% | 16.9% | 1.20% | 1.25% |
| 1: short, old | 7.8% | 10.7% | 1.23% | 1.47% |
| 2: short, all new, loss | 5.4% | 11.7% | 1.35% | 1.56% |
| 3: short, old, loss | 5.5% | 7.5% | 1.40% | 1.58% |
| 4: long, all new | 18.8% | 17.0% | 0.58% | 0.59% |
| 5: long, old | 18.9% | 18.1% | 0.57% | 0.49% |
| 6: long, all new, loss | 14.1% | 12.4% | 1.45% | 1.34% |
| 7: long, old, loss | 14.1% | 13.4% | 1.47% | 1.35% |

- With all relays new, a short poor path has about twice as many rings as now,
  because it is used like a long one. Most pass before the number has gone round.
- **Those left when it has are 4% to 19% more on short paths**, 15% with loss and
  all relays new. On long paths they are the same or fewer. A ring that is left
  lasts until a later number breaks it.

**Step 2 was not built, so its gain is a hypothesis** until `wf-3vay`'s red-team
case is run. The trial stood in for the answer with a copy that says status 2 some
time after the forged one. What is lost is the time to the answer out of the time
between adverts:

| answer after | that is two 50-byte frames on | adverts 2 s apart | 32 s, the default |
|---|---|---|---|
| never (step 1 alone) | | 41.8% | 47% |
| 50 ms | 802.15.4 (3 ms), an IP link | **94.9%** | not run |
| 290 ms | LoRa at SF7, the WL55's setting; BLE, extended (0.3 s) | 80.8% | **96%** |
| 500 ms | | 69.5% | not run |
| 950 ms | LoRa at SF9; BLE, legacy (0.9 s) | not run | **94%** |
| 6.6 s | LoRa at SF12 | not run: later than the next advert | **74%** |

LoRa is at 125 kHz and coding rate 4/8. The 32 s column is 4 seeds of 30 minutes.
The times are for an idle channel. If both frames wait behind a 300-byte advert,
SF7 takes 1.8 s, and by the same ratio about 91% is delivered.

## 7. What it costs

- **Advert size:** nothing.
- **RAM:** the trial adds 16 B for each originator, so a board's router goes from
  17,032 to 17,352 B. The marks are 5 of those 16; the rest is alignment, and
  holds step 2's "asked" flag.
- **Flash: 632 B on the WL55**, the tightest board: 232,484 to 233,116 B, both
  built here with CI's compiler and #643. **Both
  are over the budget on `main`, 232,448 B.** #643 proposes 233,472 B, which would
  leave 356 B, but it is not merged. The part itself has 24.9 KB more, so no board has
  to stay an old relay. 32 B of the 632 is the rule beyond the review's four. #652 is not in either figure, so the
  second of the two to land measures again.
- **Step 2's flash is not known**, and those 356 B will not hold it (decision 7).
- **Step 2's airtime:** two 50-byte frames with the link header, only while a node
  refuses its next hop and a neighbour says it gave up.

## 8. Alternatives considered

- **A bit in the OGM's `flags`.** Taken: `flags` and `reserved` hold the revocation
  hash, and the originator signs them.
- **A low TTL on a given-up offer.** Nodes more than that many hops behind a refused
  link lose their route.
- **Name the node in full.** Six more bytes, which BLE does not have. A clash of
  the 7 bits costs nothing but §3.4's gain for that pair.
- **Follow a mark by any other node.** Before the review's changes, 79.8% on the
  random tunnels, against 78.7%.
  But three nodes that share a relay then deliver 88.9%, against 90.4%, with nobody
  attacking.
- **The mark alone, without the order.** Enough for `wf-rjwp`'s first case, and no
  gain on tunnels that several members hear (68.6% and 75.4%, as now). The order
  needs the 7 bits on the wire from the start, and at least halves the time
  that a tunnel heard by two members holds the route (§6).
- **Let a new relay say "in good order" about a path through an old one.** Mixed
  meshes would then gain too, but the old relay may have removed a mark. The
  rules before the review did this, and §6 counts 7 to 12 times today's loops.
- **Believe a mark only when two numbers in a row carry it.** Nodes that share a
  relay would act on old offers for one more round, up to 32 s, which is the loop
  design 36 §11.3 measured.
- **Sign the mark, or tag it for each neighbour.** 64 bytes, or 16 for each
  neighbour, in every marked advert, whether or not anybody needs it. The question
  is asked only where the answer matters.

## 9. Decisions

1. **Carry the mark in `RouteVia`'s status byte** (§3.1). *Recommended:* yes. It is
   the only place that costs no bytes. The price is more short-lived rings on short
   poor paths (§6); the simulated cases without an attacker lose nothing to them.
2. **Include the order of §3.4.** *Recommended:* yes, in step 1.
3. **Build step 2.** *Recommended:* yes, after step 1. Without it the forger keeps
   what she has today, and step 1 gives her nothing more. Its gain rests on a
   stand-in and on the answer times of §6: worth it up to about SF9 at the default
   advert interval, and little at SF12. If the red-team case does not confirm it,
   step 2 is not merged.
4. **Believe a mark until it is answered** (§4). *Recommended:* yes. The other way
   round, honest nodes that share a relay could loop until each answer came.
5. **Drop the guess for status 1 later.** *Recommended:* keep it, with rule 1,
   while a rollout mixes firmware, and remove all three (the guess, rule 1 and the
   status 1 column) in the first change after every node the team runs has step 1
   (§3.5). This decision accepts only *when*; *what* status 1 is read as after
   that is settled in that change, with its own loop counts. `wf-8hfz` tracks it. Wayfinder is in beta, so older firmware is not supported beyond that.
6. **A path through an old relay gains nothing** (§3.5). *Recommended:* accept it.
   The other way round adds loops to a mesh that is half updated.
7. **The WL55 takes both steps.** *Recommended:* yes. Step 1 fits only
   once Ben has accepted the budget #643 proposes, 233,472 B; on `main`'s 232,448 B it
   does not. Step 2's PR raises the budget by what it measures, out of the 24.9 KB the part has
   left. A board without step 2 asks nothing and answers nothing, which is step 1's
   behaviour, so leaving it out stays possible.
8. **No new metric.** *Recommended:* the dissector shows the mark on the air, and
   the node that refuses its next hop already raises an alarm. A field in the
   management API can follow if an operator needs one.

## 10. For whoever builds it

**Step 1** is one PR in the routing-engineer's lane and closes `wf-rjwp`'s first
case. Build it after #643, which rewrites the same functions. #652 adds fields to
the same `rank`, and the two have not been tried together.

- **The rename comes first in this PR**: `PrevSender` becomes `RouteVia`, and
  `PREV_SENDER_*` and `stamp_prev_sender` follow, in `libs/batman` (`wire.rs`,
  `engine.rs`, `engine_tests.rs`, `CLAUDE.md`), `libs/batman/fuzz`, `libs/wayfinder`
  (`lib.rs`, `reflood_tests.rs`), `libs/wayfinder-test`, `libs/wayfinder-server`'s
  `adapter.rs`, the dissector with its tests, and a comment in
  `libs/wayfinder-protos/protos/wayfinder/v1alpha/wayfinder.proto` (only a comment,
  but that crate is the wire, so the PR waits for Ben on it). Designs that are already
  implemented keep the old name.
- `libs/batman/src/wire.rs`: the statuses, a reader, and the stamp taking the
  mark. The doc comment on `RouteVia` says that its header's `version` is the
  route status of §3.1, not a format version, and that a new format takes a new
  type number. Read the record by walking the tail. The trial first read the
  last ten bytes, and took random signature bytes for a mark about once in 500
  adverts.
- `libs/batman/src/engine.rs`: `rank`, `select_path`, `withhold`, `handle_rx`,
  `refresh_reflood`, `note_reflooded`. `libs/batman/fuzz`: `find_tvlv`.
- `libs/wayfinder-shark/wayfinder.lua`: show the mark.
- Tests first, the loops found in review, as `batman` tests with two to four
  engines that hand each other real adverts of number 11. None may close:
  1. *Compare with the mark sent.* 100 and 50 refuse relay 2. 5 offers 100 a way,
     marked 5, and 100 sends mark 5, TTL 43. 50 has sent mark 50, TTL 48, and
     hears it. 100 then hears 50's: it must not take it.
  2. *Not below the hop's mark.* 120 refuses its hop and sends mark 120. 100
     refuses 120, has nothing else, and must send 120, not 100. 110 refuses its own
     hop and hears 100; 120 hears 110. No 120 → 110 → 100 → 120.
  3. *An old relay removes the mark.* 100 sends mark 100, 30 (old) follows it and
     sends status 1, 40 follows 30 and must send status 1 too. 100 hears 40 and
     must not take it.
  4. *An older number.* Every TQ is 0. 30 routes through 100 and misses its marked
     advert. It hears the number from another neighbour, and must pass it on as
     status 1, also through `refresh_reflood`. 40 repeats it. 100 must not take it.
  5. *An old relay hides a mark from a node that sent one.* 30 hops out, 100 and 50
     refuse their hops and send marks, TTL 20 and 9. 30 (old) follows 100. 50 must
     not take 30's offer. The trial has this one:
     `an_old_relay_hides_a_mark_from_a_node_that_sent_one`.
- Then: a TQ 0 path of 16 hops in status 2 beats a refused next hop; the
  same path in status 1 does not; a mark survives a relay whose own next hop is
  good; of three nodes that refuse one relay, only the lowest keeps it; equal bits
  do not yield; a failing next hop that is not refused causes no mark. Four tests in `engine.rs` spell "given up" as TQ 0 without a mark
  and need one: `a_refused_next_hop_does_not_yield_to_a_last_resort`,
  `a_route_given_up_does_not_stand_in_for_a_better_one`,
  `a_number_two_neighbours_gave_up_counts_once` and
  `repeated_copies_of_a_number_count_once`.
- `red_team.py`: `attack_wormhole_beside_a_medium_path` turns `HELD`. **Make
  `_forge_a_route_given_up` write the mark**, or it turns `HELD` for the wrong
  reason. `attack_wormhole_joins_the_honest_way_twice` improves and stays `GAP`,
  so `wf-121` stays open for it.

### 10.1 Step 1 as built

Two rules of §3.3 are narrower than written. Without either, design 66's grid
(`a_mesh_longer_than_the_tq_scale_does_not_loop`: 4 by 10, links losing three
frames in ten, then clean) keeps a two-node loop, with nothing refused anywhere:

- **`rank` reads the status only where a path to that destination is refused
  or marked.** Elsewhere a short path at TQ 0 is read by the guess whatever its
  status, as before. Otherwise one in good order goes before a shorter one that
  says nothing (rule 6 writes 1 on every path that brought an older number), and
  that undoes design 66's "the shorter of two paths at 0 wins". A mark has to
  count as well as a refusal: in `attack_wormhole_beside_a_medium_path`, seed 0,
  `r15` refuses nobody, hears `field`'s mark, and read by the guess alone `r14`'s
  16-hop path ranks with that mark, so `r15` follows `field`'s shorter offer back
  into the tunnel and `field` sees no honest path for half the run (50%
  delivered). With the mark counted:
  `a_mark_elsewhere_makes_a_node_that_refuses_nothing_read_the_status`.
- **`withhold`: only a marked copy waits behind an unmarked route at TQ 0.** A
  copy given up by the guess waits, as before, only behind a route with TQ above
  0. Holding guessed copies behind every route in good order at TQ 0 delayed
  numbers across the grid.

**What the built rules do**, on this branch, `sim/scenarios/red_team.py`:

| case | seeds | delivered | tunnel holds the route |
|---|---|---|---|
| 16 hops, last link 140 (`attack_wormhole_beside_a_medium_path`) | 0 to 9 | 94% to 97%, mean 95.7% | 3% to 5% |
| forged, with the mark (`attack_wormhole_forges_a_route_given_up`) | 0 to 3 | 40% to 45% | 55% to 60% |
| both radios hear relays (`attack_wormhole_joins_the_honest_way_twice`) | 0 to 2 | 64% to 82% | 9% to 27% |

The forger writes mark `0xff`: nothing signs the seven bits, and the highest is
the one no node may follow. With `r3`'s own bits it is `HELD` on seed 0, only
because they happen to be lower than `field`'s.

**Loops, as built.** §10's `rings` harness, ported to this engine (not merged).
An old relay is emulated by setting status 1 on every copy it hears and sends,
which is all an old relay does to the status. On `main` it gives §6's "now"
column exactly. Runs in 100,000, seeds 0 to 99,999: a ring of one number / any
ring / one left at the end of a number.

| `CASE` | | now | §3 (trial) one number | as built | as built, rank's narrowing removed |
|---|---|---|---|---|---|
| 0 | short, all new | 320 / 7,733 / 1,199 | 47 | **149** / 16,959 / 708 | 61 / 16,873 / 629 |
| 1 | short, old | 288 / 7,793 / 1,234 | 189 | **263** / 10,409 / 953 | 201 / 10,547 / 906 |
| 2 | short, all new, loss | 132 / 5,447 / 1,354 | 19 | **45** / 11,928 / 1,273 | 22 / 11,771 / 1,174 |
| 3 | short, old, loss | 144 / 5,518 / 1,399 | 115 | **160** / 7,313 / 1,236 | 112 / 7,419 / 1,204 |
| 4 | long, all new | 385 / 18,772 / 584 | 268 | **268** / 16,968 / 588 | 268 / 16,968 / 588 |
| 5 | long, old | 374 / 18,932 / 569 | 357 | **350** / 18,142 / 497 | 350 / 18,142 / 497 |
| 6 | long, all new, loss | 164 / 14,062 / 1,447 | 69 | **69** / 12,385 / 1,341 | 69 / 12,385 / 1,341 |
| 7 | long, old, loss | 164 / 14,148 / 1,468 | 137 | **130** / 13,382 / 1,353 | 130 / 13,382 / 1,353 |

- **Long paths are as the trial measured.** On short ones the rank's narrowing
  keeps about twice the trial's rings of one number, still fewer than now in
  cases 0 to 2.
- **Case 3 is above now: 160 against 144.** That is a half-updated, lossy mesh of
  short paths, for as long as a rollout lasts. Rings left at the end of a number
  are fewer than now there (1,236 against 1,399), and in every case but 4, where
  they are level.
- Removing the narrowing brings case 3 to 112, but loops design 66's grid, a ring
  that stays on an all-new clean mesh. So the narrowing stays, and finding one that
  costs case 3 nothing is `wf-tjx8`.
- Before the mark counted in `rank` (the round-1 head), cases 0 to 3 were 237,
  295, 94 and 174; 4 to 7 are unchanged by it.

The rename covers the Rust crates. The dissector and the comment in
`wayfinder.proto` still say `PrevSender`. The dissector does not show the status
yet either. Both are filed as a bean.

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
the router without the mark, 53 is §3, 21 the review's four changes alone, 5 the
rules before the review, 1 the mark without the order, and 9 following any other
node's mark. `WF_OLD` is a bit mask of old relays, by the last byte of the address
modulo 32. The flash:
`WF_FIXED=53 just build-wl55jc`.

The loop counts of §6 are from commit `9993a58b` of that branch, seeds 0 to 99,999:

```
CASE=0,1,2,3,4,5,6,7 VARIANTS=0,5,21,53 SEEDS=100000 FROM=0 \
  cargo test -p batman --release rings -- --ignored --nocapture
```

Each line prints three counts: runs with a ring of one number, with any ring, and
with one left at the end of a number. The variants are the first table's columns, in
order. The seeds fix every draw, so the counts repeat exactly.

### 10.2 Step 2 as built

One rule of §4 is wider than written. **When** says to ask where "the next hop in
use is refused". Built that way, the forger still keeps half the traffic: once
`r3` is vouched for it is the next hop in use, so her copy of the next number,
marked, comes from the hop in use and is not asked about, and `field` goes back
into the tunnel until the number after. A node therefore asks wherever **another
path to that destination is through a refused neighbour**, in use or not
(`the_next_number_from_the_vouched_hop_is_asked_about_too`).

The rest is as §4 says: `BatmanEngine::take_route_question`, `vouches` and
`note_route_vouch` (`libs/batman/src/engine.rs`) decide; the frames are
`libs/wayfinder/src/auth/route_vouch.rs`, fuzzed by `route_query`; the router
answers or credits them in `CentralRouter::handle_route_query` and sends
questions from `poll_route_question`, which `poll_due_challenges`
(`wayfinder-driver-core`) calls for every shell.

**What it does**, `sim/scenarios/red_team.py`, seeds 0 to 9, adverts at most 2 s
apart as in §6:

| case | question off | built |
|---|---|---|
| forged, with the mark (`attack_wormhole_forges_a_route_given_up`) | 40% to 45% delivered (seeds 0 to 2) | 94% to 96%, the tunnel holds the route 3% to 6% of the time |
| forged, status 1 at TQ 0 (`attack_wormhole_forges_a_route_that_says_nothing`) | 40% to 45% (seeds 0 to 2) | 94% to 96%, the same |

Both are `HELD`. The rest of the battery and the simulator's suite are unchanged.

**What it does not cover.** Step 2 protects the asking node's own forwarding,
and the table measures only that (`field` to `hq`). A vouch clears the mark on
the asker's path but does not re-flood the number, so when the router's hold
has already passed the forged copy on, the asker's neighbours see its route at
TQ 0 / given up for that number; in this attack every number is forged, so that
can repeat each number. What a node behind `field` delivers is not measured
yet: `wf-upty` measures it, and names re-flooding the vouched number in
`note_route_vouch` as the fix if it falls short.

**Tests.** The engine's rules are `libs/batman/src/route_vouch_tests.rs`; the
router's guards around them (auth off, a `dst` that is not this node, the link
gates, the interface a question and a vouch leave on) are
`libs/wayfinder/src/route_query_tests.rs`; the tag that keeps an outsider from
asking, vouching or replaying a vouch is
`a_route_query_passes_only_under_a_fresh_genuine_tag` in
`wayfinder-driver-core`.

**What it costs.** On the WL55, measured locally against `main` at `336cbec9`:
2,644 B of flash and 172 B of statics, of which 176 B is the four questions and
four vouches in the engine. CI measured flash 236,520 and statics 33,600 at
`361686b9`, under the old budget by 1,048 B and 192 B; the budget rises to
240,640 and 34,048 to restore headroom, under §9 decision 7. The drops log
through `trace_drop`: eight callsites with fields cost 2.1 KB more.

