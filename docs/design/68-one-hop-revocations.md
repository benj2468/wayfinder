# 68 — Send a revocation one hop, and only to a neighbour that lacks it

**Status:** Accepted (#598), and steps 1 to 3 of §9 are built. Ben's idea
(2026-12-26): strip every revocation from an advert a relay passes on, let each
node send them only in its own adverts, use a hash to see which neighbours still
need them, and do not add airtime.

Amends design 45 (replaces its Part 2, §3.3 and §3.5) and design 48 (replaces
its 14 B digest, §3.1 to §3.5). PR #585, which implements design 45's Part 2,
is closed.

**Scope:**
- `libs/batman`: a relay drops `Revoke` records when it re-floods an OGM.
- `libs/wayfinder/src/auth/`: the set hash in a node's own OGMs, its check, and
  the rule for which OGMs carry records.
- `libs/wayfinder-shark`: name the two header bytes.

**Not touched:** `RevocationRecord`, the `Revoke` TVLV, OGM timing, keep-alives,
`LinkT`, and every driver shell and board crate. Nothing is persisted, no
packet gets longer, and there is no new packet type or setting.

## 1. Problem

Today a node that learns a revocation puts it in its next 6 OGMs
(`REVOKE_FLOOD_BUDGET`), and every relay repeats those records on every link.

- **It costs airtime where it is scarcest.** A record is 96 B. In a dense
  network every node sends each record in 6 of its own OGMs and again in every
  copy it relays.
- **A relayed OGM can outgrow a link.** BLE takes 270 B. #585 fixes that by
  trimming a copy for each link, in all three drivers.
- **A node that misses the 6 never learns.** The repeats are blind: nobody
  knows whether a neighbour heard one (`wf-296`, design 48).
- **A full certificate leaves no room on BLE**, so a revocation never crosses
  such a link, with #585 or without it.

## 2. Goals and non-goals

**Goals:** less airtime than today during a flood, and none added at any other
time; a node that missed a revocation gets it from a neighbour; no per-link
copies of a relayed OGM.

**Non-goals:** a node whose list is full (4 on the STM32 boards) still forgets
old records. The CA-pull of design 03 stays the backstop for a node whose
neighbours all lack a record.

## 3. Design

### 3.1 A relay drops every `Revoke` record

`stamped_len` and `stamp_prev_sender` (`libs/batman/src/wire.rs`) already leave
out the previous hop's `PrevSender` when they rebuild a relayed OGM. They leave
out `Revoke` records by the same test. No signature covers those records, and the
relay has already read them.

A relayed OGM is then never longer because of a revocation, so nothing needs
trimming for each link.

It has to happen there, where the relayed OGM is written, and not in a driver. An
OGM of up to 288 B waits in the re-flood queue (`reflood.rs`) and leaves by
another path than a longer one. A strip at the drivers' flood path misses it.

### 3.2 The hash sits in two unused header bytes

`BatmanOgmPacket` has `flags` and `reserved`, one byte each, always sent as 0 and
never read. Together they hold:

| bits | meaning |
|---|---|
| 15 | `full`: this node's list is at capacity |
| 0 to 14 | the hash of this node's live revocations, never 0. All 16 bits are 0 if it holds none |

The hash is `Blake2s(label ‖ seqno ‖ X)`, cut to 15 bits, with a result of 0
sent as 1. `X` is the XOR of a 4-byte hash of each live record's signed fields (not
of its signature: two valid signatures on one statement are the same revocation). Those are
computed when a record is stored, as in design 48 §3.1. "Live" is also as defined
there, including the 300 s margin before a record expires.

`seqno` is in the hash because 15 bits is short. Two different sets look alike
in about 1 OGM in 32,768. The next OGM has another `seqno`, so a false match
does not repeat.

**It is signed at no cost in airtime.** A relay copies both bytes unchanged
(`libs/batman/src/engine.rs`, the re-flood path), so the OGM signature can cover
them. `signed_message` gains the two bytes. One trap: `verify_ogm` skips the
signature check for a copy with the `seqno` and signature it last checked
(`last_ogm`). That memo must include these two bytes, or a changed hash on a copy
would be believed.

### 3.3 Who counts as needing a record

A node reads the hash only from an OGM that verified and names its link source as
its originator. One no newer than the last read from that neighbour may say that the
two differ, but not that they agree, and that the neighbour has room, but not that it
is full: it is either a recording or the first OGM after a restart, which counts from 1
again. It compares
the hash with its own set's hash for the same `seqno`, after taking in any records
that OGM carried. For each neighbour and link it keeps one row: whether they
**agree**, the neighbour's `full` bit, the last `seqno`, and a retry time. When
the node's own list changes, no neighbour agrees any more. A neighbour that goes
silent for `5 × i_max` is forgotten.

**Size of the table.** It has as many rows as the profile's `neighbor_keys`, since
a node reads hashes only from neighbours whose OGMs it can verify. A neighbour heard
on two links takes two rows. A row is 28 B: MAC (6), link, two flags and the
back-off step (1 each), whether the offer now going out is for it (1), and 4 each for
`seqno`, retry time, when it is forgotten, and when agreement began. Each of the 8
interface slots takes 17 B more, and each held record 4 B more, for a send count per slot.

| profile | rows | records | RAM in all |
|---|---|---|---|
| STM32F411, WL55 | 8 | 4 | 384 B |
| nRF52840, ESP32 family | 16 | 8 | 624 B |
| `default` | 64 | 32 | 2.0 KB |
| `host` | 1,024 | 1,024 | 32 KB |

**When it is full,** a neighbour that differs takes the row of one that agrees.
If no row agrees, or the newcomer itself agrees, the newcomer gets none. While
a link has a neighbour with no row, that link sends new records all 6 times. So a
board in a neighbourhood larger than its table pays what blind repeats cost
(§4). A neighbour with no row that differs and has room is still repaired. There is no
row to keep its waits in, so only the link's limit (§3.4) spaces the offers.

### 3.4 Which OGMs carry records

An own OGM on a link carries records only if some neighbour on that link does
not agree:

1. **New records**: those this node has sent fewer than 6 times on that link. The least sent
   go first, up to 4 in one OGM. Once every neighbour on the link agrees, they stop
   being new there, whatever is left of the 6. Links that shared the 6 used up each
   other's, and a neighbour then waited for a repair.
2. **Repair**: with no new records left, offer the whole set once, spread over as
   many OGMs as it needs. Then wait one `i_max` before the next offer (20 s, or
   128 s on LoRa). The first 6 waits are that long, and from there each is twice the last,
   up to one hour (§4.2). Skip a neighbour that says it is full.
   The wait starts again when this node's own list changes, or after an hour of
   agreement. If any agreement reset it, a neighbour could switch between
   agreeing and not, and be sent the whole set each time.
3. **A limit for each link**, whoever asks. One offer serves every neighbour there that differs,
   and over time at most one in 8 of a link's settled OGMs (one per `i_max`) carries
   records for a repair, after a first 16. §6 says what this is for. An offer already
   begun is finished.

A new record still resets the Trickle timer, as today. That is what makes each
hop quick: the neighbour's own next OGM both passes the record on and
acknowledges it.

**The revoked node is told too.** It should stop sending, and it only knows to if it
hears its own revocation. Its answer cannot be read, since its OGMs are now refused, so
a link where it was a neighbour gets the new record all 6 times.

**The hash can only remove repeats of a new record.** If it is missing, wrong
or lost, a new record goes out 6 times, as today, and repair then takes over.
A neighbour with no row, because the table is full, counts as not agreeing for
new records.

**Beside a full certificate that leaves no room**, every second OGM carries the
certificate's fingerprint instead, for as long as a record is owed on that link. The
signature covers the full certificate either way, and a direct neighbour normally
has it already. The OGMs between still carry the certificate, because a node that
does not hold it cannot use the others or pass them on. This is what gets a
revocation over BLE with full certificates.

## 4. What was measured

About 4,300 simulated runs of a throwaway build of this design on #585's code,
with design 45 Part 2 as #585 has it, stripping with 6 blind repeats, and this
design with the hash in adverts or in keep-alives. The meshes are a line of 8
hops, a 5 × 5 grid and 16 nodes in range of each other, with 0, 20 and 40%
loss. LoRa runs are a 5-hop line and a 3 × 3 grid at SF7 with collisions and 0
or 20% loss. Every link has the boards' own OGM timing (1 to 20 s; LoRa 5 to 128 s).

- **Every stripping run asserts** that no relayed OGM carries a `Revoke` record.
  An earlier prototype failed that for OGMs under 288 B (§3.1), and its numbers
  are gone from this doc.
- **Not modelled:** the simulator does not fragment frames, so airtime is
  worked out from each frame's length, and fragments are not lost one by one. The
  prototype did not sign the hash. It also left out the "newer than the last one
  read" check and the 300 s margin before a record expires.
- **Table size:** 64 rows, except where a row below says otherwise.

**Airtime per node** while the revocation spreads: the first minute, or 384 s on
LoRa.

| radio, certificates | revoked | no revocation | #585 | strip, 6 blind | **strip, hash** |
|---|---|---|---|---|---|
| 802.15.4, fingerprint | 1 | 0.84% | 1.74% | 1.34% | **1.32%** |
| 802.15.4, fingerprint | 4 | 0.89% | 3.26% | 1.44% | **1.34%** |
| 802.15.4, full | 1 | 1.31% | 2.68% | 2.21% | **2.18%** |
| 802.15.4, full | 4 | 1.39% | 4.14% | 2.32% | **2.22%** |
| Wi-Fi 1 Mb/s, fingerprint | 1 | 0.26% | 0.50% | 0.40% | **0.40%** |
| Wi-Fi 1 Mb/s, fingerprint | 4 | 0.28% | 0.82% | 0.43% | **0.40%** |
| BLE extended, fingerprint | 1 | 0.31% | 0.58% | 0.48% | **0.48%** |
| BLE extended, fingerprint | 4 | 0.33% | 1.10% | 0.51% | **0.48%** |
| LoRa SF7, fingerprint | 1 | 3.4% | 4.3% | 4.1% | **4.0%** |
| LoRa SF7, fingerprint | 4 | 3.5% | 5.8% | 4.6% | **4.3%** |
| LoRa SF7, full | 1 | 3.9% | 5.3% | 5.0% | **4.8%** |
| LoRa SF7, full | 4 | 4.1% | 6.6% | 5.5% | **5.2%** |

So the airtime that a revocation adds falls by 26 to 47% with one node revoked and
by 57 to 81% with four. **Stripping does nearly all of that.** The hash takes off a
little more, and its real use is the table of missed nodes below. Much of what is left is
the extra OGMs that a Trickle reset causes, not the records.

**With no revocation, and once one has settled**, #585, blind repeats and
the hash cost the same, to within the runs' noise.

**A neighbourhood larger than the table.** 16 nodes in range of each other,
802.15.4, fingerprint certificates, and 8 rows for at least 15 neighbours. Every
node learned every revocation in each of the 60 runs.

| revoked | #585 | strip, 6 blind | hash, 8 rows | hash, 64 rows |
|---|---|---|---|---|
| 1 | 2.10% | 1.63% | 1.63% | 1.61% |
| 4 | 3.87% | 1.75% | 1.75% | 1.66% |

**One row by arithmetic.** The line of 8 hops, no loss, full certificates, 4 revoked,
seed 0, first minute, per node. An own OGM is 260 B on the air (14 B link header,
18 B OGM header, 160 B certificate, 68 B signature), a relayed one is 270 B (`PrevSender`
adds 10 B), and a record is 96 B.

| what | count | bytes |
|---|---|---|
| own OGMs | 7.444 | 1,935.6 |
| records in them | 5.778 | 554.7 |
| relayed OGMs (8 for each own one) | 59.556 | 16,080.0 |
| records in those | 0 | 0 |
| `OgmEcho`s and other frames, as logged | 10.222 | 613.3 |
| **sum** | | **19,183.6** |
| the harness's own total | | 19,183.6 |

**Time until every node knows**, median and slowest 5%:

| | #585 | strip, hash |
|---|---|---|
| fast radios, fingerprint, 1 revoked | 1 s, 9 s | 6 s, 13 s |
| fast radios, fingerprint, 4 revoked | 1 s, 7 s | 6 s, 10 s |
| fast radios, full, 1 or 4 revoked | 1 s, 6 s | 6 s, 12 s |
| LoRa, fingerprint, 1 revoked | 13 s, 24 s | 24 s, 45 s |
| LoRa, fingerprint, 4 revoked | 22 s, 68 s | 35 s, 110 s |
| LoRa, full, 1 revoked | 12 s, 25 s | 29 s, 63 s |
| LoRa, full, 4 revoked | 22 s, 50 s | 41 s, 82 s |

**Nodes that miss it:**

| case | #585 | strip, hash |
|---|---|---|
| one node hears nothing for the first 60 s (40 runs) | never learns, in all 40 | learns in all 40, usually 16 s after it can hear again |
| the same for 150 s (40 runs) | never learns, in all 40 | learns in all 40, usually 56 s after |
| line of 8 hops, 60% loss, after 20 minutes | 45% of nodes missing it | 3% |
| line of 8 hops, 40% loss, after 160 s | 2 of 40 runs incomplete | 3 of 40 |
| the same after 20 minutes | 1 of 24 | 0 of 24 |
| line with a BLE link, full certificates | never crosses BLE | reaches every node |
| line with a BLE link, fingerprint, 1 revoked, after 160 s | 1 of 24 runs incomplete | 2 of 24 |
| line with a BLE link, fingerprint, 4 revoked, after 160 s | 11 of 24 runs incomplete | 1 of 24 |
| one board with room for 4 in the middle of a line, 8 revoked (36 runs) | reaches every node | 35 of 36 runs (§5) |

Six blind repeats without the hash did as badly as #585 for the node that hears
nothing, in all 80 runs.

The harness, the build's patch and the results are in `one-hop-revocations/` at
commit `5d2103e0`.

### 4.1 The same runs on the code as built

Steps 1 to 3 together, against `main` at `bc12be15`, which relays records. 10 seeds
a case: 90 runs a row on 802.15.4, 40 on LoRa. Every node learned every revocation in all
of them.

| radio, certificates | revoked | airtime, `main` | airtime, built | median spread, `main` | built |
|---|---|---|---|---|---|
| 802.15.4, fingerprint | 1 | 1.76% | **1.33%** | 1 s | 6 s |
| 802.15.4, fingerprint | 4 | 3.29% | **1.40%** | 1 s | 6 s |
| 802.15.4, full | 1 | 2.68% | **2.19%** | 1 s | 6 s |
| 802.15.4, full | 4 | 4.14% | **2.24%** | 1 s | 6 s |
| LoRa SF7, fingerprint | 1 | 4.2% | **3.9%** | 11 s | 31 s |
| LoRa SF7, fingerprint | 4 | 6.0% | **4.3%** | 20 s | 33 s |
| LoRa SF7, full | 1 | 5.3% | **5.0%** | 12 s | 30 s |
| LoRa SF7, full | 4 | 6.5% | **5.3%** | 20 s | 42 s |

A node jammed for 150 s at the end of a line of 8 hops with 20% loss learned the
revocation in all 100 runs, but in 4 of them only after 10 minutes: each offer that is
lost doubled the wait (§4.2 changed that). On `main` it never learned it, in all of the 20
runs that finished.

With the fingerprint of §3.4 (step 4): a line of 9 nodes, full certificates, one hop in the
middle capped at BLE's 270 B, 8 seeds a row. Measured on `d625306b` against `fa636861`; harness and
results are `one-hop-revocations/built/` on `claude/project-thread-2ax8ea`, commit `077694fd`. The
cap is a patch to the simulator's wheel, the `libs/wayfinder-py/src/driver.rs` change in
`one-hop-revocations/build.patch`: without it the hop is an ordinary
link and both sides give the same result. Run again on `8cf5a01b` against `474938da`, after the
limit of §3.4 was added, every figure here and in §5 for the code with the fingerprint came out the
same. Without it, no revocation crossed that hop in
any run. With it, every node learned every revocation in all of them:

| frame loss | revoked | when the last node learned the last one, median | slowest |
|---|---|---|---|
| 0% | 1 | 7 s | 7 s |
| 0% | 4 | 44 s | 53 s |
| 20% | 1 | 8 s | 14 s |
| 20% | 4 | 97 s | 170 s |
| 40% | 1 | 13 s | 27 s |
| 40% | 4 | 105 s | 316 s |

The hop loses no routes for it. Share of samples in which a node had no route across the
hop, over 60 seeds of 160 s, without and with the change: none at 0% loss, 3.2% and 2.6% at
20% loss (2.3% and 2.0% with four revoked), 45% and 45% at 40% loss (41% and 40%). What it
costs a node that lacks the certificate is in §5.

### 4.2 Six short waits before the waits grow (`wf-rwt8`)

An offer that was lost looks the same as one that did not help. As first built, every wait
was twice the last, so on a busy LoRa channel, where about half the offers are lost, four
losses in a row put the next one 32 `i_max` away. A node in range of its neighbour then
went on accepting a revoked member for up to 131 `i_max` after a jam.

The red-team LoRa case, one record, 1,000 runs for each jammer. Its links have an `i_max`
of 10 s, so the 30 s of jamming are 3 `i_max`. Runs in which the jammed node still lacks
the record, counted from the end of the jam:

| Jammer | after 12.5 `i_max` (125 s), before | now | after 60 `i_max` (600 s), before | now |
| --- | --- | --- | --- | --- |
| reactive | 77 | 4 | 21 | 0 |
| pulsed | 78 | 4 | 19 | 0 |
| spread | 77 | 4 | 21 | 0 |

**On a board these times are about 13 times longer.** The LoRa boards run an `i_max` of
128 s, so by scaling, not by measurement, the columns are 27 minutes and 2 hours after the
jam, the six short waits last 13 minutes, and the slowest run before this change is 3 hours or
more (a wait stops growing at an hour). A quieter channel also loses fewer offers, which these runs do not show.

**The gain is for a small set.** An offer carries up to 4 records an OGM, fewer over
BLE. Seven offers of 3 OGMs reach the limit for each link (§3.4), and the later ones wait
for its share. The security review modelled this (not the simulator: half of all OGMs lost,
20,000 draws a row). Share of nodes still lacking the record:

| OGMs an offer takes | after 12.5 `i_max`, before | now | after 60 `i_max`, before | now |
| --- | --- | --- | --- | --- |
| 1 | 19% | 1% | 4.7% | 0.2% |
| 3 | 20% | 10% | 2.7% | 0.7% |
| 8 (32 records) | 40% | 40% | 15% | 16% |

Raising the limit is not the answer, because it is what bounds a replay.

**Cost.** None in 344 ordinary runs (LoRa and 802.15.4, 0 to 40% loss, 1 and 4 revoked): the
airtime is the same to within 1%, because a neighbour that got the offer ends the waits. A neighbour
that never agrees gets 5 more offers, once for each change of the set. The BLE restart case
of §5 gives the same times.

**Under attack.** The limit for each link is unchanged, so in the long run an attacker can't
make a node send more than before, but it can use up the 16 OGMs sent ahead of it sooner:
in about 18 `i_max` instead of 34 with one absent member replayed (the same model). An
outsider that replays and jams for longer than that leaves its victim one repair OGM in 8
`i_max` when the jam ends. After a jam of 30 `i_max`, 30% then still lack one record 12.5
`i_max` later, against 4% before, and 0.4% after 60. Accepted: a jam of 60 `i_max` did the same to the old
schedule, and without the replay the new one is far better.

Three, four and eight short waits were tried as well: 45, 36 and 12 of 3,000 reactive runs over 125 s,
against 13 with six and 240 before. Starting the next offer as soon as the neighbour is heard to
differ again gave 9, but sends offers closer than one `i_max` apart.

## 5. Correctness and edge cases

- **It ends.** Agreement stops all sending. Without agreement, a new record goes
  out at most 6 times and repair backs off to one offer an hour.
- **Slower by one OGM per hop, in every case.** #585 passes a record on at once
  inside a relayed OGM. Here each hop waits for that node's own next OGM, which the
  Trickle reset brings in `i_min / 2` to `i_min`: 0.5 to 1 s, or 2.5 to 5 s on LoRa,
  and longer if that OGM is lost. During those seconds the revoked node is still
  trusted further away. This is the price of the design.
- **A node without the certificate gets half the OGMs, for a while.** Where a record is
  crowded out by a full certificate (BLE), every second OGM of this node on that link has only
  the fingerprint. A node that does not hold the certificate, because it restarted or its key
  cache is full (`wf-22cc`), cannot use those or pass them on, there or further away. The
  bound, per link: at most 6 such OGMs for each new record, fewer once the neighbours agree,
  and one for each record held in a repair offer, whose waits grow to an hour and which the
  limit for each link (§3.4) bounds whoever asks. Simulated for
  the worst neighbour, the node at the far end of the hop restarting with an empty cache just
  after the revocation, 60 seeds: its median time to routes across the hop did not change at 0% and 20% loss
  (18 to 23 s). The slowest tenth did get slower at 20% loss with four revoked, from 59 s to
  97 s. At 40% loss with four revoked, 31 of 60 had no full set of routes within 160 s,
  against 22; with one revoked, 35 against 37. A full
  key cache was not simulated on this hop.
- **Both sides may offer.** A hash says that two sets differ, not who lacks
  what. The one that is behind may send its set once for nothing. Design 48 avoided that
  with a count and a clock reading, which would not fit in two bytes.
- **Expired records.** A board with no clock keeps a record that a node with a
  clock has dropped, so the two never agree. Each then offers its set at the
  backed-off rate, down to once an hour, until the board learns the time.
- **A full board as the only path.** It passes on what it holds, and may forget a
  record before a neighbour that missed it comes back. In 1 of 6 runs at 40%
  loss, with 8 records issued at once, nodes behind such a board
  missed some. #585 had no such run in 6.
- **One-way links.** A neighbour this node cannot hear gets no row. It cannot
  route through this node either, since a route needs proof both ways.
- **Multicast groups.** A node with 10 or more groups has no room for a record
  over BLE, even with a fingerprint. It leaves the groups out of that OGM (design
  45 §3.7).

## 6. Security

- **An outsider** cannot forge or change a hash, since it is signed. It can replay a
  recorded OGM with its signer's address as the link source. One recorded before the last
  revocation says that its signer differs, so it starts a repair, also from a node that is not
  there. Without the limit of §3.4, five recorded members put records in every OGM a node sent. With
  it, a link spends at most one in 8 of its settled OGMs that way, each with up to 4 records of 100 B:
  one in 160 s, or in 17 min on LoRa. It cannot use up what an honest neighbour needs, because
  that neighbour hears the repairs the replays start. Recordings from as many members as the
  table has rows (8 on the smallest boards) take every row, but a neighbour on another link still
  gets its repair, without a row (§3.3). A replayed OGM that agrees
  or says `full` cannot hide a neighbour that restarted without its list, because that neighbour's
  own OGMs still say that it differs and has room. A replayed OGM from before a neighbour's list filled
  up can start a repair that makes it drop a record. That gives an outsider nothing new: it can already
  attach recorded revocations to a replayed OGM and send them to that neighbour itself. An outsider can
  still cut the unsigned records out by overpowering a frame, as today. The
  neighbour's next hash then shows they are missing, and they are sent again.
- **A captured member** can claim to differ for ever. That costs each neighbour
  the 6 sends of a new record, 7 offers one `i_max` apart (§4.2), and then the backed-off
  ones. Switching
  between the two claims gains it nothing, and going silent until its row is dropped gains it
  no more than the limit for each link (§3.4). Enough captured members can fill
  a table with rows that differ. An honest neighbour then gets new records 6 times
  and repairs without a row, at the link's limit. A member can claim to
  agree, which harms only itself. A captured relay that holds a record back can already do
  that today by dropping it.
- **A jammer** can no longer make a node miss a revocation for good by jamming for
  a few seconds (`wf-296`). It has to jam every offer.

## 7. Migration

Adding the two bytes to the signed message means old and new nodes reject each
other's OGMs. **Every node must be updated together.** Ben said on 2026-12-22 that
nothing needs reserving before a stable v1, so this is the time to do it.

## 8. Alternatives considered

- **The hash in keep-alives** (Ben's first idea). They are signed on a secured
  mesh, so they could carry it safely. But they are off by default, and each is an
  88 B frame of its own. Every 5 s, that adds about 0.1 points of airtime per
  node on 802.15.4, with no revocation too. On LoRa every 30 s it added 0.6 to
  0.8 points, on top of 2.4 to 3.2. It was not faster overall.
- **Blind repeats with no hash** (stripping alone). This gets nearly all of the
  airtime saving. But a node that misses all 6 still never learns (`wf-296`), and full
  certificates still keep a revocation off BLE. **On a busy LoRa link it is worse than
  what we have**, which the runs in §4 were too quiet to show. In the four-node LoRa
  scene of `red_team._jammed_revocation_run` with the jammer off, the node two hops away
  missed the revocation in this many runs (60 seeds each, less
  those where the four never formed a mesh):

  | coding rate | records relayed, as today | strip, 6 blind | strip, hash, as built |
  |---|---|---|---|
  | 4/5 | 4 of 60 | 25 of 60 | **0 of 60** |
  | 4/7 | 14 of 60 | 35 of 60 | **3 of 60** |
  | 4/8 | 9 of 56 | 31 of 56 | **0 of 56** |

  So stripping must not land before the hash and the sending rule.
- **A fixed first repair wait of 60 s.** One `i_max` did better or as well in every
  lossy case for the same airtime. The node jammed for 60 s learned 16 s after it could
  hear again, not 51 s.
- **Design 48's 14 B record.** It grows every own OGM while a revocation is live,
  and splits a fingerprint OGM into two fragments on 802.15.4.
- **An unsigned hash.** Old and new nodes could then mix. But anyone in range could repeat
  a node's OGM with a changed hash, and delay a repair cheaply.
- **Keep #585.** It is faster by about one OGM per hop, but costs the most airtime,
  and leaves the BLE and missed-node problems open.
- **A neighbour table sized apart from `neighbor_keys`** (design 48 proposed 4, 8 and
  16). It would save 96 to 192 B on a board, and make the fallback to 6 repeats
  common there.

**Left for its own PR:** a relay can also swap a full certificate for its
fingerprint, because the signature covers the full certificate either way. The
security review of #587 found this, and the code confirms it. It would save 148 B
on each relayed copy and fix `wf-xw0d`. A node with a full key cache could then keep
losing that certificate (#594), so it needs its own simulation first.
Design 45 §3.7 does it for an OGM that does not fit its link, half of the time.

## 9. Steps

Each is a PR with its failing tests first. All of them land before boards are
updated.

**Built in the order 2, 3, 1, 4.** Stripping alone loses revocations on a busy LoRa link
(§8), so it waits for the hash and the sending rule.

1. **routing-engineer.** The relay drops `Revoke` records (`stamped_len`,
   `stamp_prev_sender`), with a fuzz run. Its tests must show that 6 blind repeats still
   reach every node on a clean line, and that no relayed OGM carries a record, both for one that
   waits in the re-flood queue and for one too long to.
2. **security-engineer**, reviewed by the routing-engineer for the two header fields in
   `libs/batman/src/wire.rs`. The hash: computed, signed, checked, and in the
   `last_ogm` memo. The Wireshark dissector shows it. **Built.** Nothing reads it yet.
3. **security-engineer.** The sending rule of §3.4, with the table of §3.3. Test a new
   record, a lost acknowledgement, a jammed node, a full neighbour, a full table, a
   neighbour that switches between agreeing and not, a set larger than one OGM, and a
   link with room for one record. **Built.** The red-team cases
   `attack_*jammed*revocation_flood*` move from `GAP` to `HELD` here, not in step 4. Check the WL55's stack with `just stack-budget`, and every
   board's RAM in the `footprint` report.
4. **security-engineer.** The fingerprint beside a record that would not fit. **Built.** Two
   figures in `GetMetrics` (`wf-5yr6`): how many neighbours have differed for ten minutes or
   longer, and how many repairs were sent. **Built.** The second is a count and not design 48's
   rate, which would read zero at nearly every poll. The debug log names the neighbour.

Until step 1 lands, a relayed OGM that is too long for BLE because of a revocation
is still refused there, as on `main` today (`wf-233`).

## 10. Decisions for Ben

1. **Accept a slower spread for less airtime?** Recommended: yes. **This reverses your
   decision of 2026-12-08** to build design 45's Part 2. That doc (§8 F) rejected
   stripping because relaying is the fast path. The cost is `i_min / 2` to
   `i_min` for each hop, in every case: about 6 s instead of 1 s across the simulated
   meshes on fast radios, and 24 to 41 s instead of 12 to 22 s on LoRa. The gain is 26 to
   81% less added airtime, and that a node which missed the record gets it later.
   **Decided 2026-12-26: yes.**
2. **Sign the hash, so that all nodes must be updated together?** Recommended: yes, now,
   before a stable release. **Decided 2026-12-26: yes.**
3. **Close #585?** This replaces nearly all its code. **Decided 2026-12-26: yes**, and it is
   closed. Its two new beans are in this PR: `wf-xw0d`, and `wf-5yr6` (show a
   neighbour that still lacks a revocation), which goes with step 4.

## 11. File map

- `libs/batman/src/wire.rs`: `BatmanOgmPacket`, `stamped_len`, `stamp_prev_sender`
- `libs/wayfinder/src/auth/ogm.rs`: `signed_message`, `augment_ogm_with_cert_record`,
  `verify_ogm`
- `libs/wayfinder/src/auth/revocation_list.rs`: `attach_to_ogm`, the cached record hashes
- `libs/wayfinder/src/auth/mod.rs`: `REVOKE_FLOOD_BUDGET`, the neighbour rows
- `libs/wayfinder/src/lib.rs`: pass the sender and link into `verify_ogm`
- `libs/wayfinder/src/reflood.rs`: `HELD_OGM_LEN`, why the strip belongs in the engine
- `sim/scenarios/red_team.py`: the jammed-node case
