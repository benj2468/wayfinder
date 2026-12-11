# 46 — End-to-end delivery reports: a data-plane signal for the router

**Status:** Proposed. Roadmap 2.1 (ml lane). §9 has four decisions for Ben, each
with a recommendation. No code until the doc is accepted. The Rust is the
routing and security engineers' (roadmap R.2). The ml lane builds the sim and
model halves (§7).

**Scope:**
- `libs/batman/src/wire.rs`: two new packet types, `UnicastTracked` (0x0f) and
  `DeliveryReport` (0x10) (§3.1, §3.3).
- `libs/batman/src/engine.rs`: relay `UnicastTracked` exactly as `Unicast`.
  Phase 2 only: one `u8` per path and one multiply in `effective_tq` (§3.6).
- `libs/wayfinder`: a new `delivery.rs` holding the two ledgers (§3.2, §3.4).
  `handle_local` writes the tracked header. Local delivery feeds the receiver
  ledger, and `poll` emits due reports. `auth/pairwise.rs` gets one
  end-to-end tag helper over the existing pairwise key (§3.3).
- `libs/wayfinder-alarm`: one `AlarmKind` (§5).
- `libs/wayfinder-py`: one read-only binding for the ledger (§7).
- `libs/wayfinder-shark`, `sim/src/wayfinder_sim/forge.py`: the two packet types.

**Not touched:** the OGM and its TVLVs, Trickle, path ageing, the next-hop
proof (design 36), link symmetry and OgmEcho (designs 30 and 41), the
hop-by-hop directed trailer, multicast, and the `LinkT`/`FrameIo` surface.

## 1. Motivation

Every input to BATMAN's path choice comes from OGMs: TQ, the learned interval,
keep-alives, the proof. A relay that forwards OGMs and drops data therefore looks
perfect. `sim/scenarios/selective_forwarding.py` (12-radio authenticated field
grid, team → HQ at 10 pkt/s, the relay carrying it captured at t = 40 s, seeds
0–9, `main` at `6dc5285`):

| behaviour | delivered after onset (median / worst / best) | TQ before → after |
|---|---|---|
| honest | 0.998 / 0.993 / 1.000 | 157.4 → 157.0 |
| grayhole (drops 50%) | 0.508 / 0.479 / 0.633 | 157.4 → 156.7 |
| selective forwarding | 0.000 / 0.000 / 0.384 | 157.4 → 156.9 |
| blackhole (silent) | 0.958 / 0.914 / 0.973 | 157.4 → 156.7 |

The blackhole is routed around in 1.3–5.0 s, so on every seed an honest
detour exists. The selective forwarder keeps the route at the same TQ until
the run ends. The red-team battery records this as a GAP (#290, design 09
§8.14), and roadmap 2.1 is where it is to be closed: *no model can catch a
selective forwarder from OGM-only features*. The ML next-hop model
(`ml/README.md`) has the same blind spot, because every feature it reads comes
from the same OGM state.

Design 36 closes the **outsider** version (a keyless wormhole that swallows
data) with a per-hop count authenticated by the pairwise key. It cannot close
the **insider** version: a captured member holds real keys, so it can answer a
proof with any count it likes. Only the destination knows what arrived. That
is the signal this design adds.

## 2. Goals and non-goals

Goals:
- A source learns, per destination and per first hop, what share of the
  data it sent actually arrived, within seconds, from evidence the relays
  cannot forge on an authenticated mesh.
- That ratio is state in `CentralRouter` (root `CLAUDE.md`, *metrics are
  first-class*), exposed to operators, to the alarm board and to the ML
  feature set.
- Phase 2 (§3.6, decision §9.2): the ratio discounts the path's rank, so the
  source moves off a first hop whose data does not arrive.

Non-goals:
- **Locating the attacker.** A source learns that data sent via neighbour N
  to D did not arrive. It does not learn which hop beyond N dropped it.
- **Routing around a dropper that every first hop leads to.** The source
  controls only its first hop (§4.4).
- **Payload confidentiality or per-frame acknowledgement.** Reports are
  aggregate and periodic. No frame is retransmitted.
- Multicast and broadcast data. They have no single destination to report
  back. A later doc can extend this to design 17's per-listener frames.
- An open mesh as an *attack* defence. With no keys, a report is
  unauthenticated (§4.2). On an open mesh the signal is for operators and
  accidental loss only.

## 3. Design

### 3.1 The tracked unicast header

A tracked data frame needs a source and a sequence number. The current
unicast header has neither (`BatmanUnicastPacket`: type, version, ttl, dest).

```
UnicastTracked (0x0f), 17 bytes, then the payload
  packet_type u8   = 0x0f
  version     u8   = BATMAN_VERSION
  ttl         u8
  dest        Mac  the final destination
  orig        Mac  the source node
  seqno       u16  big-endian, per (orig, dest), wraps
```

It is 8 bytes larger than `Unicast` (9 bytes). On a 164-byte rylr998 fragment
that is 4.9% of the payload. It is routed exactly like `Unicast`:
`handle_unicast` matches both types, and a relay copies `orig` and `seqno`
unchanged. It is a separate type rather than a version bump of `Unicast`, so
the two can be parsed side by side during an upgrade (§9.1).

**All or nothing.** A source with tracking on sends *every* unicast data frame
as `UnicastTracked`. If only some frames were tracked, an insider could tell
them apart by type and drop only the untracked ones. Tracking is one
mesh-wide setting (`delivery_reports: bool` in the router config, default off
until Phase 1 is measured), not a per-flow choice.

### 3.2 The source ledger

`CentralRouter` keeps up to `MAX_TRACKED_DESTS` rows (capacity-profile
constant: 4 on a board, 16 on a host), one per destination it is sending to,
least-recently-sent evicted:

```
dest          Mac
next_seqno    u16
first_hops    [Mac; 4]    the first hops this row has used, one per path slot
sent_ring     [u2; 64]    per seqno of the last 64: which first_hops slot it went to
group_sent_ms [u32; 8]    send time of the first seqno of each group of 8
per slot:     ratio u8 (0..=255 = 0..1), judged u16, last_judged_ms u32
```

That is 6 + 2 + 24 + 16 + 32 + 28 = 108 bytes per row, so a board's 4 rows
cost about 0.43 KB. Timeouts (§3.4) are kept per group of 8 seqnos, not per
seqno: a group times out by its first frame's send time, which judges its
later frames up to 8 frame gaps early, and only in the lost direction.

`handle_local` already resolves the next hop before building the header. It
now also takes `seqno = row.next_seqno++` and records the slot of the first
hop it resolved into `sent_ring[seqno % 64]`.

### 3.3 The report

The destination keeps up to `MAX_REPORTING_SOURCES` rows (4 on a board, 32 on
a host), one per source it is receiving from:

```
orig            Mac
highest         u16   highest seqno received (serial-number arithmetic, RFC 1982)
bitmap          u64   bit i set = seqno (highest - i) received
since_report    u8    frames received since the last report
last_report_ms  u32
```

That is 22 bytes per row. Every locally delivered `UnicastTracked` updates its
source's row. The destination sends a report to `orig` when 16 frames have
arrived since the last one, or 2 s have passed and at least one has
(`REPORT_EVERY_FRAMES`, `REPORT_EVERY_MS`). A source that stops sending
stops receiving reports, and that costs nothing.

```
DeliveryReport (0x10), 25 bytes + 16-byte tag
  packet_type u8   = 0x10
  version     u8
  ttl         u8
  dest        Mac  the data's source, which this report is routed to
  orig        Mac  the data's destination, which sends the report
  highest     u16  big-endian
  bitmap      u64  big-endian
  tag         [u8; 16]  end-to-end tag (below)
```

It is routed hop by hop like a `Unicast`, and it carries the normal hop-by-hop
directed trailer on an authenticated mesh as well.

**End-to-end tag.** On an authenticated mesh, `tag = MAC(K_SD, "wf-dr" ||
header without the ttl || highest || bitmap)`, where `K_SD` is the pairwise key
the two endpoints already derive from each other's certificates.
`OgmAuth::cache_neighbor` caches it for every originator whose OGM verified,
not only one-hop neighbours (`auth/pairwise.rs`). The `ttl` is left out
because relays decrement it. The domain string keeps a report tag from ever
validating as a directed-frame or proof tag (the same separation
`auth/mod.rs` documents for the proof response). On an open mesh the tag is
all zeros and the receiver ignores it.

**Replay.** A report needs no counter. It speaks only about the seqnos in
`(highest - 64, highest]`. A replayed old report covers seqnos the source
judged long ago (§3.4), so it changes nothing. A report whose `highest` is
ahead of anything the source has sent is discarded.

### 3.4 Judging

The source judges a seqno once, and only once, when either of these happens:
- a report with a valid tag covers it. The seqno counts as received if its
  bit is set and lost if it is not.
- it is still uncovered `REPORT_TIMEOUT_MS` (5 s: two report periods plus a
  round trip) after it was sent. It counts as **lost**.

The timeout rule is what makes the signal hard to evade. An insider that drops
the data, the reports or both produces the same verdict: lost. It cannot
produce a report claiming "received" without `K_SD`.

Judged seqnos accumulate per first-hop slot. Once a slot has 8 judged
seqnos (`MIN_JUDGED`), its ratio is folded into an EWMA,
`ratio ← ratio/2 + window/2`, and the slot's count restarts. Between windows
the ratio decays toward "unknown" with a 60 s half-life
(`RATIO_HALF_LIFE_MS`). That keeps an old verdict from following a neighbour
forever once traffic stops flowing through it (§4.3). An unknown ratio reads
as 1.0 everywhere it is used.

### 3.5 What the prototype says

The ledger's judgement was replayed offline over the sim's per-packet traces
(`Flow.hops`, which records each packet's first hop). Windows were 2 s of send
time, judged 1 s after each window ended, with the EWMA above, `MIN_JUDGED` 8,
and the alarm threshold 0.5. This assumes a lossless report path, which is
generous. The timeout rule (§3.4) means a lost report can only make the
verdict *worse*, so detection would be no slower.

- **Captured relay, `selective_forwarding.py`, seeds 0–9.** The captured
  first hop was flagged 3–5 s after onset on 9 seeds, and 11 s after onset on
  seed 4, where traffic had been split across three first hops. The grayhole
  (50%) hovers at the threshold and was flagged after 7–17 s. No honest first
  hop was flagged in 1,228 windows across the three behaviours.
- **Honest drawn fields, `reroute_sweep.py`'s `RANGES` and flow pick,
  seeds 0–39** (39 usable fields, 5 pkt/s from 20 s to 100 s, adverts only,
  nothing failed). 98 of 1,260 windows (7.8%), on 16 fields, fell below 0.5.
  No field that delivered ≥ 90% overall had a single one. 29 of the 98 were
  on a first hop whose noiseless link is ≥ 0.95, so the loss was beyond the
  first hop. All of it was real loss, mostly the marginal-link pattern of
  #227 and seed 1's two-node loop (#223, #289).

So the signal does what it should on an attack. On an honest field it reports
the truth, which includes accidental loss. That is useful (§5), but it is the
reason §3.6 is a separate decision.

### 3.6 Phase 2: rank by it

`NeighborStats` gains `delivery: u8` (255 = unknown or perfect).
`CentralRouter` writes it through a new
`BatmanEngine::set_delivery(dest, neighbour, ratio_u8)` whenever a slot's ratio
changes or decays. `effective_tq` becomes:

```
base = if keepalive_missed { 0 } else { last_tq }
base * delivery / 255
```

It is a read-time overlay like the keep-alive zeroing, so `last_tq` is never
mutated and the factor heals when the ratio does. It applies only on an
authenticated mesh (`require_proof`), for the reason in §4.2.

On the captured grid this turns a selective forwarder's 157 into 0 within one
judged window. The blackhole runs show the detour is found within about 5 s
of that, so the expected outage is roughly 5–10 s, against today's "until
the attacker stops". Decay brings the attacker back into contention about
once every half-life. One window of loss per 60 s is about 3% of the stream,
and it is the price of not blacklisting forever on one verdict.

## 4. Correctness and edge cases

### 4.1 Bounded state, bounded traffic

Both ledgers are fixed-capacity with least-recent eviction. An evicted source
row only delays judgement: its pending seqnos are judged on timeout, as lost,
and that is the safe direction. Report traffic is at most one per 16 data
frames or one per 2 s per active source, and it stops when data stops.

### 4.2 Who can lie

- **An insider relay on an authenticated mesh** cannot forge a report. It can
  drop reports or data, and either reads as loss (§3.4). It can rewrite `orig`
  or `seqno` on data it relays. The real source then gets no report covering
  those seqnos, which reads as loss. Whoever is named in `orig` gets a report
  for seqnos it never sent and discards it (ahead of `next_seqno`, or no
  matching row).
- **An insider at the destination** controls the destination's own traffic
  anyway. It can claim it received nothing, which costs that source only its
  route *to that destination*. The factor is per `(dest, neighbour)`, never
  per neighbour.
- **On an open mesh** anyone can forge a report. A forged "nothing arrived"
  for an honest first hop would push traffic onto the forger's path. So on an
  open mesh the ratio feeds metrics, the alarm and the ML features, and never
  ranking.

### 4.3 Loops and oscillation

The factor only lowers a path's rank, so it cannot create a path. A route
that the factor moves stays one that BATMAN already considered viable, the
same fail-safe `ml/README.md` gives the learned model. Two paths alternating
under the factor need both ratios to fall, and with the 60 s half-life the
alternation period is bounded below by that. A loop through the destination's
neighbours (#286) loses data, which this signal sees as loss on the first hop
that sends into it. It does not see the loop itself.

### 4.4 Limits

- **A dropper past the first hop that every first hop leads to.** It is
  detected (ratio and alarm) but not avoided. Avoiding it needs source routing
  or per-hop reports, which is out of scope.
- **A grayhole under the threshold** stays under the alarm. Under Phase 2 it
  is still discounted in proportion. A 10% dropper costs its path 10% of its
  rank, which may or may not move the route. That is the right answer for an
  expected-delivery metric.
- **Low-rate flows** judge slowly: at 1 pkt/s, a window of 8 takes 8 s. The
  timeout keeps that from becoming never.
- **No key for the other end.** The end-to-end tag needs `K_SD`, which the
  key cache holds only while it has room for the other endpoint's
  certificate (`MAX_NEIGHBOR_KEYS`). Without it, a destination cannot tag a
  report, and the source judges on timeout: the route reads as lossy. That
  fails safe, but it fails noisily on a board whose cache is smaller than the
  set of nodes it talks to, so the metric counts untaggable reports
  separately.
- **Seqno wrap**: 65,536 frames per destination. At 64 in flight, serial
  arithmetic stays unambiguous.

### 4.5 Tests the implementation starts from

Each is a failing test before its code, per the `tdd` skill:

1. A `UnicastTracked` frame round-trips through `wire.rs`, and a relay
   forwards it with `orig` and `seqno` unchanged and `ttl` decremented.
2. With tracking on, `handle_local` emits only `UnicastTracked`, with
   consecutive seqnos per destination.
3. The receiver ledger sends a report after 16 frames, or after 2 s and one
   frame, and never with no new frame. Its bitmap matches the seqnos
   delivered, including across a seqno wrap.
4. The source ledger judges a reported seqno once. A seqno uncovered after
   the timeout is judged lost. A replayed old report changes nothing, and a
   report ahead of `next_seqno` is refused and counted.
5. A report whose tag does not verify under `K_SD` is refused (authenticated
   mesh). One tagged for a different `(orig, dest)` pair is refused too.
6. The ratio decays toward unknown with the half-life when nothing is judged.
7. In `wayfinder-test`, a three-node line with the relay dropping only
   `UnicastTracked` (a test-only egress filter): the source's ratio for that
   first hop falls below 0.5 within `REPORT_TIMEOUT_MS` + 2 report periods,
   and the alarm is raised.
8. Phase 2 only: in a diamond, the source's route moves off the dropping
   first hop, and returns to it once the drop stops and the ratio has
   recovered.
9. The capacity tests (`capacity_tests.rs`) cover both ledgers at capacity,
   with least-recent eviction.

## 5. Observability

- **`AlarmKind::DataNotDelivered`**, `Subject::Node` (the first hop), raised
  when a slot's ratio first falls below 0.5 with at least 16 judged seqnos,
  and cleared when it rises back above 0.7. On an honest field this alarm is
  true: it is accidental loss (§3.5), and an operator wants it.
  #160 covers the dashboards' naming of new kinds.
- A management read (`add-metric`): per tracked destination, per first hop,
  the ratio, the judged count and the age of the last verdict. Also the two
  ledgers' occupancy as `TableOccupancy`, and a saturating counter of reports
  refused (bad tag, ahead of `next_seqno`, no row).
- `trace!` on each report sent or received (metadata only, per the logging
  rules). `debug!` on each alarm transition.

## 6. Relation to other designs

- **Design 36** (per-hop proof with delivery counts) is for an *outsider*
  wormhole, and it costs 8 bytes per proof round. This design is for an
  *insider* anywhere on the path, and it costs 8 bytes per data frame plus
  reports. They do not compete, and design 36 §7 already says so.
- **Design 41** (rank by OGM reception ratio) measures the first hop's
  *control* plane for every destination, with no traffic needed. This design
  measures the *data* that flows, end to end. Design 41 fixes most of the
  accidental loss in §3.5 before any data is sent. This design catches what
  design 41 cannot see by construction: loss that is selective, or beyond the
  first hop.
- **Design 27** (link-layer encryption) hides packet types from an outsider,
  not from an insider, who decrypts per hop. Nothing here changes.

## 7. The ml lane's half

None of this needs a Rust change from the ml lane:

1. **Sim (before Phase 1 code lands).** A `wayfinder_sim.delivery` module that
   computes the §3.2–§3.4 ledger from `Flow` traces, as the §3.5 prototype
   did. It is the reference the Rust is checked against: a parity test runs
   both on the same seeds once the binding exists.
2. **Binding (Phase 1, out of lane, a few lines).** `PyDriver.delivery_ratios()
   -> list[(dest, neighbour, ratio, judged)]`.
3. **Features (`ml/src/.../schema.py`, schema v3).** Two per-candidate columns,
   `delivery` (ratio, 1.0 if unknown) and `delivery_judged`
   (log-scaled count). The oracle already labels around an insider
   (`oracle.withhold`), so roadmap 2.2's retrain needs no label change.
4. **Scenarios.** `selective_forwarding.py` gains a Phase 2 arm, and the
   red-team battery's selective-forwarding case is re-judged by the security
   engineer (roadmap S.4).

## 8. Alternatives considered

- **A. Watchdog overhearing** (Marti et al., 2000): the sender listens for its
  next hop retransmitting. It needs a shared medium in both directions, which
  rules out `UdpMulti`/VPN links, directional radios and multi-interface
  relays. It also catches only the first hop, and a dropper can transmit
  with a corrupted body or at low power. Rejected as the primary signal.
- **B. Per-hop acknowledgements.** Airtime per frame on a duty-cycled medium,
  and an insider acks what it then drops. Rejected for the same reason as
  design 36 §8.C.
- **C. Infer delivery from transport traffic** (TCP retransmits on the TAP).
  The router never sees the transport, and UDP flows give nothing to infer
  from. Rejected.
- **D. Track only a sample of frames, or send dedicated probes.** Anything
  distinguishable from ordinary data can be forwarded selectively. Rejected:
  this is why §3.1 is all or nothing.
- **E. Carry counts in the destination's OGM.** OGMs are flooded, so every
  node would pay for every pair's counts, and OGMs are signed by the
  originator but cannot be paced by data. Rejected for cost.
- **F. Per-neighbour factor instead of per `(dest, neighbour)`.** Simpler
  state, but one dishonest destination (§4.2) or one lossy far branch would
  then penalise a neighbour for every route through it. Rejected.

## 9. Decisions for Ben

1. **Wire compatibility.** Two new packet types. A node that predates them
   drops `UnicastTracked` instead of relaying it, so a mixed mesh with tracking
   on loses data across old relays. **Recommendation:** no `BATMAN_VERSION`
   bump, upgrade in lockstep, and keep the setting off by default, as
   design 36 §9.1 recommends for its own change. Every node builds from this
   tree. The alternative is a version bump, which drops *all* frames between
   mixed nodes.
2. **Phase 2 (ranking) in or out.** **Recommendation:** accept the design with
   Phase 2, but build it only after Phase 1 has run in the sim's reroute and
   mobility sweeps with the factor computed and *not applied*. The PR that
   turns it on quotes those sweeps' delivery and reroute numbers with and
   without it. The §3.5 honest-field numbers say it will also act on
   accidental loss, and that interacts with design 41.
3. **Lane split.** **Recommendation:** `wire.rs` and the engine are the
   routing engineer's (R.2). The end-to-end tag and the report's tag check are
   the security engineer's. `delivery.rs`, the alarm and the metric are the
   routing engineer's. Order: the sim reference (ml) → wire + ledgers +
   metric (routing) → tag (security) → binding and features (ml) → Phase 2
   (routing).
4. **Constants.** `REPORT_EVERY_FRAMES` 16, `REPORT_EVERY_MS` 2000,
   `REPORT_TIMEOUT_MS` 5000, `MIN_JUDGED` 8, `RATIO_HALF_LIFE_MS` 60000, alarm
   at 0.5 and clear at 0.7. **Recommendation:** accept them as starting
   points. They are configuration, not wire, and the Phase 1 sim run (point 2)
   is where they get tuned. On LoRa at a few frames per minute, a 5 s timeout
   is too short. It should be the larger of 5 s and three times the source's
   own measured inter-frame gap. This doc proposes that rule, and the
   implementer tests it.

## 10. Key file map

- `libs/batman/src/wire.rs`: `BatmanPacketType` (add 0x0f, 0x10), new
  `BatmanUnicastTrackedPacket`, `BatmanDeliveryReportPacket`.
- `libs/batman/src/engine.rs:2106` `handle_unicast`: match the tracked type.
  `:648` `effective_tq` and `NeighborStats` for Phase 2.
- `libs/wayfinder/src/lib.rs:3195` `handle_local`: build the tracked header and
  feed the source ledger. The local-delivery path feeds the receiver ledger.
  `poll` emits due reports and judges timeouts.
- `libs/wayfinder/src/auth/pairwise.rs`: `tag_report`/`verify_report` over
  `NeighborKeys::pairwise_key`.
- `libs/wayfinder-alarm`: `AlarmKind::DataNotDelivered`.
- `libs/wayfinder-py`: `delivery_ratios()`.
- `sim/src/wayfinder_sim/forge.py`: `PACKET_UNICAST_TRACKED`,
  `PACKET_DELIVERY_REPORT`. `sim/src/wayfinder_sim/insider.py` classifies
  only `PACKET_BCAST`, `PACKET_UNICAST` and `PACKET_MCAST` as data
  (`DATA_PACKET_TYPES`), so 0x0f must be added there or every insider
  scenario silently stops dropping tracked data.
- `sim/scenarios/selective_forwarding.py`, `sim/scenarios/reroute_sweep.py`:
  the §3.5 numbers, and the Phase 2 arm.
- `libs/wayfinder-shark`: dissect both types.
