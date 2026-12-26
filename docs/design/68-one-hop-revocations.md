# 68 — Send a revocation one hop, and only to a neighbour that lacks it

**Status:** Proposed. Ben's idea (2026-12-26): strip every revocation from an
advert a relay passes on, let each node send them only in its own adverts, use a
hash to see which neighbours still need them, and do not add airtime. Merging
this accepts §10's recommendations.

Amends design 45 (replaces its Part 2, §3.3 and §3.5) and design 48 (replaces
its 14 B digest, §3.1 to §3.5). PR #585, which implements design 45's Part 2,
would be closed.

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

### 3.2 The hash sits in two unused header bytes

`BatmanOgmPacket` has `flags` and `reserved`, one byte each, always sent as 0 and
never read. Together they hold:

| bits | meaning |
|---|---|
| 15 | `full`: this node's list is at capacity |
| 0 to 14 | the hash of this node's live revocations, never 0. All 16 bits are 0 if it holds none |

The hash is `Blake2s(label ‖ seqno ‖ X)`, cut to 15 bits, with a result of 0
sent as 1. `X` is the XOR of a 4-byte hash of each live record. Those are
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

A node reads the hash only from an OGM that verified, came straight from its
originator, and is newer than the last one read from that neighbour. It compares
the hash with its own set's hash for the same `seqno`, after taking in any records
that OGM carried. For each neighbour and link it keeps one row: whether they
**agree**, the neighbour's `full` bit, the last `seqno`, and a retry time. When
the node's own list changes, no neighbour agrees any more. A neighbour that goes
silent for `5 × i_max` is forgotten.

### 3.4 Which OGMs carry records

An own OGM on a link carries records only if some neighbour on that link does
not agree:

1. **New records**: those this node has sent fewer than 6 times. The least sent
   go first, up to 4 in one OGM. Once every neighbour agrees, they stop being new,
   whatever is left of the 6.
2. **Repair**: with no new records left, offer the whole set once, spread over as
   many OGMs as it needs. Then wait 60 s before the next offer, doubling to
   one hour. Skip a neighbour that says it is full. Agreement resets the wait.

A new record still resets the Trickle timer, as today. That is what makes each
hop quick: the neighbour's own next OGM both passes the record on and
acknowledges it.

**The hash can only remove repeats of a new record.** If it is missing, wrong
or lost, a new record goes out 6 times, as today, and repair then takes over.
A neighbour with no row, because the table is full, counts as not agreeing for
new records and gets no repair of its own.

**Beside a full certificate that leaves no room**, the OGM carries the
certificate's fingerprint for that one send, if the record then fits. The
signature covers the full certificate either way, and a direct neighbour normally
has it already. This is what gets a revocation over BLE with full certificates.

## 4. What was measured

About 4,000 simulated runs of a throwaway build of this design on #585's code,
with design 45 Part 2 as #585 has it, stripping with 6 blind repeats, and this
design with the hash in adverts or in keep-alives. The meshes are a line of 8
hops, a 5 × 5 grid and 16 nodes in range of each other, with 0, 20 and 40%
loss. LoRa runs are a 5-hop line and a 3 × 3 grid at SF7 with collisions and 0
or 20% loss. Every link has the boards' own OGM timing (1 to 20 s; LoRa 5 to 128 s).
The simulator does not fragment frames, so airtime is worked out from each frame's
length, and fragments are not lost one by one. The prototype did not sign the hash.

**Airtime per node** while the revocation spreads: the first minute, or 384 s on
LoRa.

| radio, certificates | revoked | no revocation | #585 | strip, 6 blind | **strip, hash** |
|---|---|---|---|---|---|
| 802.15.4, fingerprint | 1 | 0.84% | 1.74% | 1.70% | **1.40%** |
| 802.15.4, fingerprint | 4 | 0.89% | 3.26% | 1.45% | **1.35%** |
| 802.15.4, full | 1 | 1.31% | 2.68% | 2.21% | **2.18%** |
| 802.15.4, full | 4 | 1.39% | 4.14% | 2.33% | **2.22%** |
| Wi-Fi 1 Mb/s, fingerprint | 1 | 0.26% | 0.50% | 0.50% | **0.42%** |
| Wi-Fi 1 Mb/s, fingerprint | 4 | 0.28% | 0.82% | 0.43% | **0.41%** |
| BLE extended, fingerprint | 1 | 0.31% | 0.58% | 0.57% | **0.50%** |
| BLE extended, fingerprint | 4 | 0.33% | 1.10% | 0.52% | **0.49%** |
| LoRa SF7, fingerprint | 1 | 3.4% | 4.3% | 4.4% | **4.0%** |
| LoRa SF7, fingerprint | 4 | 3.5% | 5.8% | 4.8% | **4.3%** |
| LoRa SF7, full | 1 | 3.9% | 5.3% | 5.0% | **4.8%** |
| LoRa SF7, full | 4 | 4.1% | 6.6% | 5.6% | **5.3%** |

Much of what is left is the extra OGMs that a Trickle reset causes, not the records.

**With no revocation, and once one has settled**, #585, blind repeats and
the hash cost the same, to within the runs' noise.

**Time until every node knows**, median and slowest 5%:

| | #585 | strip, hash |
|---|---|---|
| fast radios, fingerprint, 1 revoked | 1 s, 9 s | 1 s, 10 s |
| fast radios, fingerprint, 4 revoked | 1 s, 7 s | 6 s, 16 s |
| fast radios, full, 1 revoked | 1 s, 6 s | 6 s, 10 s |
| LoRa, fingerprint, 1 revoked | 13 s, 24 s | 14 s, 30 s |
| LoRa, fingerprint, 4 revoked | 22 s, 68 s | 38 s, 131 s |
| LoRa, full, 1 revoked | 12 s, 25 s | 30 s, 58 s |

**Nodes that miss it:**

| case | #585 | strip, hash |
|---|---|---|
| one node hears nothing for the first 60 s (40 runs) | never learns, in all 40 | learns in all 40, usually 45 s after it can hear again |
| the same for 150 s, watched for 10 minutes (40 runs) | never learns, in all 40 | 38 of 40, usually 80 s after |
| line of 8 hops, 60% loss, after 20 minutes | 45% of nodes missing it | 4% |
| line with a BLE link, full certificates | never crosses BLE | reaches every node |
| line with a BLE link, fingerprint, 4 revoked, after 160 s | 11 of 24 runs incomplete | 1 of 24 |
| one board with room for 4 in the middle of a line, 8 revoked (36 runs) | reaches every node | 35 of 36 runs (§5) |

The harness, the build's patch and the results are in `one-hop-revocations/` on
the branch `claude/project-thread-2ax8ea`.

## 5. Correctness and edge cases

- **It ends.** Agreement stops all sending. Without agreement, a new record goes
  out at most 6 times and repair backs off to one offer an hour.
- **Slower by about one OGM per hop.** #585 passes a record on at once inside a
  relayed OGM. Here each hop waits for that node's own next OGM, which the Trickle
  reset brings within `i_min`: 1 s, or 5 s on LoRa. During those seconds
  the revoked node is still trusted further away. This is the price of the design.
- **Both sides may offer.** A hash says that two sets differ, not who lacks
  what. The one that is behind may send its set once for nothing. Design 48 avoided that
  with a count and a clock reading, which would not fit in two bytes.
- **Expired records.** A board with no clock keeps a record that a node with a
  clock has dropped, so the two never agree. Each then offers its set at the
  backed-off rate, down to once an hour, until the board learns the time.
- **A full board as the only path.** It passes on what it holds, and may forget a
  record before a neighbour that missed it comes back. In 1 of 6 runs at 40%
  loss, with 8 records issued 40 s apart, nodes behind such a board
  missed one. #585 had no such run in 6.
- **One-way links.** A neighbour this node cannot hear gets no row. It cannot
  route through this node either, since a route needs proof both ways.
- **Multicast groups.** A node with 10 or more groups still has no room for a
  record over BLE, even with a fingerprint (`wf-anmm`).

## 6. Security

- **An outsider** cannot forge or change a hash, since it is signed. An old OGM is
  not newer than the last one read, so replaying it does nothing. An outsider can
  still cut the unsigned records out by overpowering a frame, as today. The
  neighbour's next hash then shows they are missing, and they are sent again.
- **A captured member** can claim to differ for ever. That costs each neighbour
  the 6 sends of a new record and then the backed-off offers. It can claim to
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
  node on 802.15.4, with no revocation too. On LoRa every 30 s it added 0.7 to
  0.9 points, on top of 2.4 to 3.1. It was not faster overall.
- **Blind repeats with no hash.** With fingerprint certificates and one
  revocation, this costs as much as #585, and a node that misses all 6 still
  never learns.
- **Design 48's 14 B record.** It grows every own OGM while a revocation is live,
  and splits a fingerprint OGM into two fragments on 802.15.4.
- **An unsigned hash.** Old and new nodes could then mix. But anyone in range could repeat
  a node's OGM with a changed hash, and delay a repair cheaply.
- **Keep #585.** It is faster by about one OGM per hop, but costs the most airtime,
  and leaves the BLE and missed-node problems open.

**Left for its own PR:** a relay can also swap a full certificate for its
fingerprint, because the signature covers the full certificate either way. The
security review of #587 found this, and the code confirms it. It would save 148 B
on each relayed copy and fix `wf-xw0d`. A node with a full key cache could then keep
losing that certificate (#594), so it needs its own simulation first.

## 9. Steps

Each is a PR with its failing tests first. All of them land before boards are
updated.

1. The relay drops `Revoke` records (`stamped_len`, `stamp_prev_sender`), with a
   fuzz run. Its tests must show that 6 blind repeats still reach every node on a
   clean line.
2. The hash: computed, signed, checked, and in the `last_ogm` memo. The Wireshark
   dissector shows it.
3. The sending rule of §3.4, with the row per neighbour. Test a new record, a lost
   acknowledgement, a jammed node, a full neighbour, a set larger than one OGM, and a link
   with room for one record. Check the WL55's stack with `just stack-budget`.
4. The fingerprint beside a record that would not fit. The red-team case
   `attack_jammed_through_the_revocation_flood` moves from `GAP` to defended. The rate
   of repair offers becomes a metric, as in design 48 §7.

Until step 1 lands, a relayed OGM that is too long for BLE because of a revocation
is still refused there, as on `main` today (`wf-233`).

## 10. Decisions for Ben

1. **Accept a slower spread for less airtime?** Recommended: yes. It takes
   seconds longer, and every node gets the record in the end.
2. **Sign the hash, so that all nodes must be updated together?** Recommended: yes, now,
   before a stable release.
3. **Close #585?** Recommended: yes, when this merges. This replaces nearly all its code.
   Its two new beans move: `wf-xw0d` is in this PR, and `wf-5yr6`
   (show a revocation that a link has never carried) becomes the metric in step 4.

## 11. File map

- `libs/batman/src/wire.rs`: `BatmanOgmPacket`, `stamped_len`, `stamp_prev_sender`
- `libs/wayfinder/src/auth/ogm.rs`: `signed_message`, `augment_ogm_with_cert_record`,
  `verify_ogm`
- `libs/wayfinder/src/auth/revocation_list.rs`: `attach_to_ogm`, the cached record hashes
- `libs/wayfinder/src/auth/mod.rs`: `REVOKE_FLOOD_BUDGET`, the neighbour rows
- `libs/wayfinder/src/lib.rs`: pass the sender and link into `verify_ogm`
- `sim/scenarios/red_team.py`: the jammed-node case
