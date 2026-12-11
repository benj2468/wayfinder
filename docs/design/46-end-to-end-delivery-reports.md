# 46 — End-to-end delivery reports: a data-plane signal for the router

**Status:** Proposed. Roadmap 2.1 (ml lane). §9 has four decisions for Ben, each
with a recommendation. No Rust until the doc is accepted. The Rust is the
routing and security engineers' (roadmap R.2). The ml lane builds the sim and
model halves (§7); the sim reference ships with this doc
(`sim/src/wayfinder_sim/delivery.py`, `sim/scenarios/delivery_reports.py`).

**Scope:**
- `libs/batman/src/wire.rs`: two new packet types, `UnicastTracked` (0x0f) and
  `DeliveryReport` (0x10) (§3.1, §3.3).
- `libs/batman/src/engine.rs`: relay `UnicastTracked` in `handle_unicast`, and
  route `DeliveryReport` through `handle_credential_control` (§3.7). Phase 2
  only: a `(dest, neighbour) → u8` factor map read by `select_path` (§3.6).
- `libs/wayfinder`: a new `delivery.rs` holding both ledgers and building both
  frames (§3.2–§3.4, §3.7), the packet-type gates (§3.7), and one constructor
  argument, a per-boot nonce (§3.1).
- `libs/wayfinder/src/auth/pairwise.rs`: the data and report tags, both
  `wayfinder_auth::frame_tag` under the existing pairwise key (§3.1, §3.3).
- `libs/wayfinder-driver-core`: `RequiredProof` for the two types (§3.7).
- `libs/wayfinder-alarm`: one `AlarmKind` (§5).
- `libs/wayfinder-py`: one read-only binding for the ledger (§7).
- `libs/wayfinder-shark`, `sim/src/wayfinder_sim/forge.py`,
  `sim/src/wayfinder_sim/insider.py`: the two packet types.

**Not touched:** the OGM and its TVLVs and the TQ a node advertises (§3.6),
Trickle, path ageing, the next-hop proof (design 36), link symmetry and
OgmEcho (designs 30 and 41), the hop-by-hop directed trailer, multicast, and
the `LinkT`/`FrameIo` surface.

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
- Phase 2 (§3.6, decision §9.2): the ratio lowers the path's rank in this
  node's own selection, so the source moves off a first hop whose data does
  not arrive.

Non-goals:
- **Locating the attacker.** A source learns that data sent via neighbour N
  to D did not arrive. It does not learn which hop beyond N dropped it.
- **Routing around a dropper that every first hop leads to.** The source
  controls only its first hop (§4.4).
- **Payload confidentiality or per-frame acknowledgement.** Reports are
  aggregate and periodic. No frame is retransmitted.
- Multicast and broadcast data. They have no single destination to report
  back. A later doc can extend this to design 17's per-listener frames.
- An open mesh as an *attack* defence. With no keys nothing is
  authenticated (§4.2). On an open mesh the signal is for operators and
  accidental loss only.

## 3. Design

The design rests on one invariant, which every rule below exists to keep:

> **A "received" verdict at the source means the destination verified that
> exact frame.** The destination counts a frame only when its end-to-end data
> tag verifies (§3.1); it reports only what it counted, under a tag bound to
> the frame's `(epoch, seqno)` (§3.3); and an `(epoch, seqno)` pair is never
> reused under one pairwise key (§3.1). Everything else a relay can do (drop,
> delay, rewrite, replay) can only turn a verdict into "lost".

### 3.1 The tracked unicast header

A tracked data frame needs a source, a sequence number that names it, and a
tag only the two endpoints can make. The current unicast header has none of
these (`BatmanUnicastPacket`: type, version, ttl, dest).

```
UnicastTracked (0x0f), 29 bytes, then the payload
  packet_type u8       = 0x0f
  version     u8       = BATMAN_VERSION
  ttl         u8       byte 2, as in Unicast: relays decrement it in place
  dest        Mac      the final destination
  orig        Mac      the source node
  epoch       u32      big-endian, per (orig, dest) row (below)
  seqno       u16      big-endian, per (orig, dest) row, wraps
  tag         [u8; 8]  end-to-end data tag (below)
```

It is 20 bytes larger than `Unicast` (9 bytes): 12.2% of a 164-byte rylr998
fragment. It is routed exactly like `Unicast`: `handle_unicast` matches both
types, and a relay changes only `ttl`. It is a separate type rather than a
version bump of `Unicast`, so the two can be parsed side by side during an
upgrade (§9.1).

**Data tag.** `tag = frame_tag(K_SD, (epoch << 16) | seqno, "wf-dt" ‖
version ‖ orig ‖ dest, payload)[..8]`. `frame_tag` is
`wayfinder_auth::frame_tag` (`libs/wayfinder-auth/src/pairwise.rs`: keyed
BLAKE2s, length-prefixed context), so this is no new construction. `K_SD` is
the pairwise key the two endpoints already derive from each other's
certificates; `OgmAuth::cache_neighbor` caches it for every originator whose
OGM verified, not only one-hop neighbours. The context carries `orig`, so an
`S→D` tag never verifies as a `D→S` one (the reflection `frame_tag`'s doc warns
of), and the domain string separates it from the directed-frame tag, the proof
response and the report tag (§3.3), the same separation `auth/mod.rs`
documents. The `ttl` is left out because relays decrement it. Only the two
endpoints compute it: one BLAKE2s pass over the payload at the source and one
at the destination, none at a relay.

The tag is the full 16-byte `frame_tag` truncated to 8 bytes, to keep the
header within 20 bytes of `Unicast`. A forgery is an online guess at 2⁻⁶⁴, each
guess a multi-hop frame to the destination, and the same reasoning as
design 27's 8-byte ICV option (#221). The report keeps the full 16 bytes,
because it is rare (§3.3) and it is the frame whose forgery would matter
most. On an open mesh both tags are zero and ignored.

**The destination counts only a frame whose tag verifies.** A frame that fails
is delivered or dropped exactly as an untracked unicast is today, but it never
touches the receiver ledger: it does not create a row, set a bit or move
`highest`. So a relay that forwards a header-only or junk-payload frame under
a real `(orig, seqno)` earns no "received", and an off-path member that
injects a far-ahead `seqno` moves nothing.

**Epoch.** `K_SD` is static for the life of the two certificates, and
`next_seqno` lives in RAM: it restarts at a reboot and wraps after 65,536
frames. Without more, `(seqno)` would repeat under one key and a recorded
report would vouch for a later frame (§4.2). The epoch makes `(epoch, seqno)`
unique per key:

- A source draws a fresh epoch whenever it creates a row (first frame to a
  destination, or re-creation after eviction):
  `epoch = frame_tag(self_key, row_counter, "wf-epoch" ‖ boot_nonce, dest)[..4]`,
  where `self_key` is the self-agreement PRF key `auth/proof.rs` already uses
  for challenge nonces and `row_counter` counts row creations this boot.
- At a seqno wrap the row's epoch becomes `epoch + 1` (wrapping), so a wrap
  never reuses a pair, and the destination can tell a successor epoch from a
  stale one (§3.3).
- **`boot_nonce: u64` is new.** The router core has no entropy source
  (`auth/proof.rs` says why), and a PRF over a counter repeats after a reboot,
  so the shell passes 64 random bits to the router's constructor. Every shell
  has them: a host from `getrandom`, the nRF52840 from its RNG peripheral, the
  ESP32 from the SAR-ADC TRNG it already mints its seed from, the STM32WL55 from
  its RNG peripheral, the tick driver and the sim from their seed. Two boots
  collide on a row's epoch at 2⁻³² per row created. The same nonce would also
  close the reboot replay `auth/pairwise.rs` documents for the directed
  counter, which is noted there as needing "a per-boot epoch"; that is a
  separate change and not part of this design.

**All or nothing.** A source with tracking on sends *every* unicast data frame
as `UnicastTracked`. If only some frames were tracked, an insider could tell
them apart by type and drop only the untracked ones. Tracking is one
mesh-wide setting (`delivery_reports: bool` in the router config, default off
until Phase 1 is measured), not a per-flow choice. A frame to a destination
whose `K_SD` the source does not hold is still sent tracked, with a zero tag;
the destination cannot verify it and does not count it, so it reads as lost
(§4.4).

### 3.2 The source ledger

`CentralRouter` keeps up to `MAX_TRACKED_DESTS` rows (capacity-profile
constant: 4 on a board, 16 on a host), one per destination it is sending to,
least-recently-sent evicted:

```
dest            Mac
epoch           u32
next_seqno      u16
first_hops      [Mac; 4]     the first hops this row has used, one per slot
sent_ring       [u2; 64]     per seqno of the last 64: its first_hops slot
judged          u64          per seqno of the last 64: judged yet
group_last_ms   [u32; 8]     send time of the *last* seqno sent into each group of 8
gap_ms          u32          EWMA of this row's inter-send gap (weight 1/8)
grace_until_ms  u32          end of a new epoch's grace (§3.4)
per slot ×4:    ratio u8 (0..=255 = 0..1, 255 also "unknown"),
                window_n u8, window_rx u8, judged u16, last_fold_ms u32,
                alarmed bool
```

That is 6 + 4 + 2 + 24 + 16 + 8 + 32 + 4 + 4 + 4×10 = 140 bytes per row, so a
board's 4 rows cost 560 bytes.

`handle_local` already resolves the next hop before building the header. It
now also takes `seqno = row.next_seqno++`, records the first hop's slot in
`sent_ring[seqno % 64]`, clears its `judged` bit and sets
`group_last_ms[(seqno / 8) % 8] = now`. A frame dropped before a next hop is
chosen (no route) takes no seqno and is not tracked.

### 3.3 The report

The destination keeps up to `MAX_REPORTING_SOURCES` rows (4 on a board, 32 on
a host), one per source it is receiving from:

```
orig               Mac
epoch              u32
highest            u16   highest seqno counted (serial-number arithmetic, RFC 1982)
bitmap             u64   bit i set = seqno (highest - i) counted
since_report       u8    frames counted since the last report
first_unreported_ms u32  when the oldest of those arrived
last_counted_ms    u32
gap_ms             u32   EWMA of the inter-arrival gap (weight 1/8)
```

That is 33 bytes per row. Rules:

- **A row is created only by a frame whose data tag verifies** (§3.1).
  Eviction is least-recently-counted. A spoofed `orig` cannot verify, so it can
  neither create a row nor displace one; a member can hold at most the one row
  for its own MAC, so pushing every real source out of a board's 4 rows needs
  4 members with real keys, each sending real tracked traffic.
- **Epoch.** A verified frame of the row's epoch updates it. One of
  `epoch + 1` is the source's wrap: the row moves to it, keeping the bitmap
  across the boundary by serial arithmetic. Any other epoch is a new source
  row (a reboot or an eviction at the source) or a replay of an old one, and
  the two cannot be told apart. The row adopts it only once no frame of the
  current epoch has been counted for two report periods (below). An old
  frame replayed alongside a live stream is therefore never adopted, and a
  stream that really restarted is adopted within two periods.
- **Window.** A verified seqno up to 2¹⁵ ahead of `highest` (serial
  arithmetic) advances it, shifting the bitmap; one behind sets its bit if it
  is within the 64. Only the source can produce a verified seqno, so a jump is
  the source's own: the frames in between were lost.
- **When to report.** When `REPORT_EVERY_FRAMES` (16) frames have been counted
  since the last report, or when the report period has passed since
  `first_unreported_ms`. The period is
  `clamp(PERIOD_GAPS × gap_ms, REPORT_MIN_MS, REPORT_MAX_MS)` = `clamp(4 ×
  gap, 2 s, 120 s)`. Never with nothing new counted, so a source that stops
  sending stops receiving reports.

```
DeliveryReport (0x10), 47 bytes
  packet_type u8   = 0x10
  version     u8
  ttl         u8       byte 2
  dest        Mac      the data's source, which this report is routed to
  orig        Mac      the data's destination, which sends the report
  epoch       u32      big-endian, the epoch `highest` belongs to
  highest     u16      big-endian
  bitmap      u64      big-endian
  tag         [u8; 16] end-to-end report tag
```

`tag = frame_tag(K_SD, (epoch << 16) | highest, "wf-dr" ‖ version ‖ orig ‖
dest, bitmap)`, the full 16 bytes, compared with `verify_frame_tag` in
constant time. On an authenticated mesh the report also carries the normal
hop-by-hop directed trailer (24 bytes), like any directed frame, so it is
71 bytes on the air per hop.

**Replay.** A report is bound to `(epoch, highest)`, and the source refuses a
report whose epoch is neither the row's nor, for seqnos still unjudged in the
ring, the one before it (a wrap). Within one epoch, a report covers only
seqnos it was recorded after, and each seqno is judged once (§3.4), so a
replayed report either covers seqnos already judged, which changes nothing,
or is a genuine late report. A report recorded before a reboot or a wrap names
an epoch the row no longer has and is refused, and counted (§5). A report
whose `highest` is ahead of `next_seqno` is refused and counted too.

### 3.4 Judging

The source judges each seqno once, at the first of:

1. **A report with a valid tag that covers it**: received if its bit is set,
   lost if not.
2. **Its group's timeout**: still unjudged `timeout` after the *last* send into
   its group of 8, `timeout = 2 × period + 1 s` with `period` computed as in
   §3.3 from the row's own `gap_ms`. Lost. Timing a group from its last frame
   errs late, never early: no frame is past its deadline before a report could
   have covered it, at any rate. The report's worst case is one period after
   the frame arrives plus the trip back; the second period absorbs a
   destination whose inter-arrival gap runs up to twice the source's
   inter-send gap (loss up to 50%), and the 1 s covers the trip.
3. **Leaving the ring**: when `seqno + 64` is sent and `seqno` is still
   unjudged. Lost. A report's bitmap covers 64 seqnos, so nothing older could
   be covered anyway. It bounds an honest flow: verdicts stay correct while
   `rate × (report trip + 16 / rate) < 64`, that is, `rate × trip < 48` (48
   pkt/s at a 1 s round trip). Above that, honest frames are judged lost here.
   Counting them "unknown" instead would let an insider that drops every report
   go unjudged at high rates, so the ring judges them lost and the limit is
   stated.

A new epoch (§3.1) gets a **grace**: until `grace_until_ms` = creation + 2 ×
period + timeout, or until the first valid report for the epoch, whichever
comes first, a seqno is judged only by rule 1; rules 2 and 3 skip it. That
covers the destination's adoption delay (§3.3) so a source's reboot or
eviction does not read as loss. It is bounded, so an insider that drops
every report gets it once per row creation, which it cannot trigger.

The timeout rule is what makes the signal hard to evade. An insider that
drops the data, the reports or both produces the same verdict: lost. It
cannot produce a "received" (§3, the invariant).

Verdicts accumulate per first-hop slot. Each `MIN_JUDGED` (8) fold into the
slot's ratio, `ratio ← decayed/2 + window/2`, where `decayed` is the previous
ratio moved toward "unknown" (1.0) with a 60 s half-life
(`RATIO_HALF_LIFE_MS`) for the time since the last fold. That keeps an old
verdict from following a neighbour forever once traffic stops flowing through
it (§4.3). An unknown ratio reads as 1.0 everywhere it is used.

**How long detection takes.** About `timeout` + one group's span + one more
window, because the EWMA needs a second bad window to fall from 1.0 below 0.5.
At 10 pkt/s that is 5 + 0.7 + 0.8 = 6.5 s, which is what §3.5 measures. At
1 pkt/s it is 9 + 7 + 8 ≈ 24 s; at one frame per 20 s, 161 + 140 + 160 s,
about 8 min.

### 3.5 What the sim reference says

`sim/src/wayfinder_sim/delivery.py` replays §3.2–§3.4 over the simulator's
per-packet traces (`Flow.sent`, `Flow.hops` for each packet's first hop,
`Flow.received`), and `sim/scenarios/delivery_reports.py` produces every
number below (`uv run --group sim python sim/scenarios/delivery_reports.py`,
about 2.5 min). It is deterministic per seed, and `sim/tests/test_delivery.py`
pins its rules. It assumes a lossless report path with a 0.2 s trip; a lost
report can only turn a verdict into "lost", so detection would be no slower.

**The simulator's insider only drops.** It does not forward header-only or
junk frames and does not replay reports, so these numbers say nothing about
those evasions. The tags of §3.1 and §3.3 are what refuse them, tests 5 and
5b (§4.5) are where that is checked, and §7.4 adds both to the red-team
battery.

- **Captured relay, `selective_forwarding.py`, seeds 0–9.** The selective
  forwarder was flagged 3.7–6.5 s after onset on 9 seeds, and 11.3 s on seed
  4, where traffic had been split across first hops. The grayhole (50%) was
  flagged after 3.5–9.3 s, the blackhole after 3.3–6.5 s on 9 seeds (seed 9
  had already been routed around). No alarm was raised against any other
  first hop in the 40 runs, and none in the 10 honest runs (about 1,000
  windows).
- **Honest drawn fields, `reroute_sweep.py`'s `RANGES` and flow pick,
  seeds 0–39** (39 usable fields, 5 pkt/s from 20 s to 100 s, adverts only,
  nothing failed). 178 of 1,901 windows (9.4%), on 22 fields, fell below 0.5,
  and the alarm rose on 16 fields. Of the 16 fields that delivered ≥ 90%
  overall, two had one low window each and none was alarmed. The alarmed
  fields delivered 17–89%: real loss, mostly the marginal-link pattern of
  #227 and seed 1's two-node loop (#223, #289).

So the signal does what it should on an attack. On an honest field it reports
the truth, which includes accidental loss. That is useful (§5), but it is the
reason §3.6 is a separate decision.

### 3.6 Phase 2: rank by it, locally

**Decision: the factor applies in `select_path` only.** The re-flooded OGM's
TQ and `next_hop_unproven_ok` keep using the undiscounted `effective_tq`.

`effective_tq` also sets the TQ this node advertises when it re-floods an OGM
(`engine.rs`, `outbound_ogm.tq = computed_tq.min(via_tq)`), so folding the
factor in there would advertise one node's verdict about its own flows to
every node downstream as a lower TQ to `dest`. That is the wrong scope, for
three reasons:
- The verdict is about *this node's* flows. A downstream node sending to
  `dest` has its own ledger and its own first hops; if its data is also lost,
  its ledger says so.
- It would let one node's traffic pattern move a whole subtree's routes, and
  §4.3's oscillation argument would have to be mesh-wide: verdicts feeding
  OGMs feeding other nodes' selections feeding their verdicts. Kept local,
  each node's selection depends only on its own verdicts and the unchanged
  OGM state, and §4.3's argument holds per node.
- On a selected path that the factor demoted from, the node advertises the
  TQ of the path it actually uses, which is the honest number.

`next_hop_unproven_ok` ranks certificate-plane traffic, which is not tracked,
so a data verdict says nothing about it.

**The factor lives in the engine, keyed by `(dest, neighbour)`, outside
`NeighborStats`.** The engine gains
`delivery: FnvIndexMap<(Mac, Mac), u8, MAX_DELIVERY_FACTORS>`
(`MAX_DELIVERY_FACTORS = 4 × MAX_TRACKED_DESTS`, one per ledger slot), written
by `CentralRouter` through `BatmanEngine::set_delivery(dest, neighbour,
factor)` whenever a slot's ratio changes, and removed when it returns to
unknown or the ledger row is evicted. It is the shape of `proven`: router
judges, engine holds the value, and the value does not live in a path record.
So a path that ages out and is relearned, or is evicted from a full four-path
table (#230), comes back under the same factor. A discounted relay cannot
reset its verdict by going quiet for one ageing budget. Only the source's own
ledger eviction clears it, which happens when the source stops sending to that
destination, and then the route to it no longer matters.

`select_path` ranks by:

```
effective_tq(now, p) * delivery.get(&(dest, p.neighbor_ident)).unwrap_or(255) / 255
```

It is a read-time overlay like the keep-alive zeroing, so `last_tq` is never
mutated and the factor heals when the ratio does. Since `select_path` is also
what forwards transit traffic, a source's verdict about `(D, N)` moves the
traffic it relays toward D as well as its own. That is intended: the
verdict is about whether data to D survives N, whoever's data it is. It
applies only on an authenticated mesh (`require_proof`), for the reason in
§4.2.

On the captured grid this turns a selective forwarder's 157 into 0 within one
judged window. The blackhole runs show the detour is found within about 5 s
of that, so the expected outage is roughly 10–12 s, against today's "until
the attacker stops". Decay brings the attacker back into contention about
once every half-life. One detection's worth of loss per 60 s is about 10% of
the stream at 10 pkt/s, and it is the price of not blacklisting forever on
one verdict. Phase 2's sweep (§9.2) measures it.

### 3.7 Who handles which packet type

Every gate that classifies a BATMAN packet type gets an explicit arm for both,
so neither falls into a catch-all:

| gate | `UnicastTracked` 0x0f | `DeliveryReport` 0x10 |
|---|---|---|
| `link_may_tx` (`lib.rs`), `LinkFeatures` | `tx_data` | `tx_data` |
| rx data gate (`lib.rs`, `handle_frame`) | `rx_data` | `rx_data` |
| `inner_offset` (`lib.rs`) | 29, the header | never reaches it; named, returns `payload.len()` (empty inner frame) |
| `RequiredProof` (`wayfinder-driver-core`) | `Tag` | `Tag` |
| `handle_rx` dispatch (`engine.rs`) | `handle_unicast`, beside `Unicast` | `handle_credential_control` |

- **Data gate for reports.** A report exists only because data flows, so it
  rides the data gate, as next-hop proof does: a link an operator set to carry
  no data stays quiet. The consequence is stated rather than hidden: a flow
  whose *reverse* route crosses a `tx_data`/`rx_data`-off link gets no reports
  and reads as lost. `LinkFeatures` asymmetry is for fronting terminal meshes,
  where an operator who turns tracking on is told by the alarm that the return
  path is closed.
- **Routing a report.** The engine forwards it toward `dest` exactly as it
  forwards `CertReq`/`CertReply` (`handle_credential_control`: TTL, next hop,
  `DeliverLocal` at the destination). It needs the routing table and nothing
  else, and the engine already has that arm. At the destination,
  `CentralRouter` hands the `DeliverLocal` to `delivery.rs` in one call, the
  way the four credential arms are one call each.
- **Where `delivery.rs` lives.** `libs/wayfinder/CLAUDE.md` puts new
  control-plane exchanges in `auth/` so each builds its own frames. The
  ledgers have to run on an open mesh, where `CentralRouter::auth` is `None`,
  so `delivery.rs` sits beside `auth/` and follows the same pattern: it builds
  both headers and reads `K_SD` through a borrowed key view of `OgmAuth` when
  there is one. The tag computation itself stays in `auth/pairwise.rs`.

## 4. Correctness and edge cases

### 4.1 Bounded state, bounded traffic

Both ledgers and the engine's factor map are fixed-capacity with least-recent
eviction. An evicted source row only delays judgement: its pending seqnos are
dropped unjudged, and its factors are removed. An evicted receiver row costs
its source one timeout's worth of "lost" verdicts, the safe direction.
Receiver rows are created only by verified frames (§3.3).

Report traffic is at most one report per 16 counted frames, or one per report
period, per active source, and it stops when data stops. Per data frame:

| stream | frames per report | report bytes per data frame, per hop |
|---|---|---|
| ≥ 8 pkt/s | 16 | 4.4 |
| 2–8 pkt/s | 4–16 (2 s period) | 4.4–18 |
| one per 0.5–30 s | 4 | 18 |
| one per 30–120 s | 4 → 1 (120 s cap) | 18 → 71 |

On LoRa (SX126x/RYLR998 PHY, BW 125 kHz, CR 4/5, 8-symbol preamble, explicit
header, CRC, before the driver's own framing), with a 100-byte payload and an
authenticated directed trailer: an untracked data frame is 133 bytes, a
tracked one 153 bytes, a report 71 bytes.

| SF | untracked frame | tracked frame | report | added per data frame (1 report per 4) |
|---|---|---|---|---|
| 7 | 220 ms | 251 ms | 128 ms | 31 + 32 = 63 ms (+29%) |
| 9 | 697 ms | 800 ms | 411 ms | 103 + 103 = 206 ms (+30%) |
| 12 | 5.1 s | 5.7 s | 3.1 s | 0.66 + 0.78 = 1.4 s (+28%) |

About 30% more airtime per data frame, half of it the header and half the
reports, at any spreading factor. **That cost is accepted** for a mesh that
turns tracking on: it is the price of a data-plane signal an insider cannot
forge, tracking is off by default (§3.1), and an operator on a duty-cycled
LoRa mesh who does not face the insider threat leaves it off. Halving the
report share means `PERIOD_GAPS` 8, which doubles detection time at low rates;
§9.4 keeps it at 4.

### 4.2 Who can lie

- **An insider relay on an authenticated mesh** cannot make a "received"
  verdict (§3, the invariant). Dropping data or reports reads as lost (§3.4).
  Forwarding a header-only or junk-payload frame under a real `(orig, seqno)`
  fails the data tag, so the destination does not count it and it reads as
  lost. Rewriting `orig`, `epoch` or `seqno` fails the tag likewise. Replaying
  a recorded data frame sets a bit for a frame that did reach the
  destination's path before, which the insider could equally have forwarded
  then. Replaying a recorded report changes nothing within an epoch and is
  refused across one (§3.3).
- **An off-path member** cannot create or move a receiver row: anything it
  injects under another source's `orig` fails the tag (§3.1, §3.3).
- **An insider at the destination** controls the destination's own traffic
  anyway. It can claim it received nothing, which costs that source only its
  route *to that destination*. The factor is per `(dest, neighbour)`, never
  per neighbour.
- **On an open mesh** anyone can forge a frame or a report. A forged "nothing
  arrived" for an honest first hop would push traffic onto the forger's path.
  So on an open mesh the ratio feeds metrics, the alarm and the ML features,
  and never ranking.

### 4.3 Loops and oscillation

The factor only lowers a path's rank in this node's own `select_path`, so it
cannot create a path, and it changes nothing any other node sees (§3.6). A
route that the factor moves stays one that BATMAN already considered viable,
the same fail-safe `ml/README.md` gives the learned model. Two paths
alternating under the factor need both ratios to fall, and with the 60 s
half-life the alternation period is bounded below by that. A loop through the
destination's neighbours (#286) loses data, which this signal sees as loss on
the first hop that sends into it. It does not see the loop itself.

### 4.4 Limits

- **A dropper past the first hop that every first hop leads to.** It is
  detected (ratio and alarm) but not avoided. Avoiding it needs source routing
  or per-hop reports, which is out of scope.
- **A grayhole under the threshold** stays under the alarm. Under Phase 2 it
  is still discounted in proportion. A 10% dropper costs its path 10% of its
  rank, which may or may not move the route. That is the right answer for an
  expected-delivery metric.
- **Low-rate flows** judge slowly, in proportion to their rate (§3.4), and
  never wrongly: the timeout is timed from a group's last frame and scales
  with the gap.
- **High-rate flows over a slow return path** are judged lost past
  `rate × trip ≈ 48` (§3.4, rule 3).
- **More than 50% loss** stretches the destination's inter-arrival gap past
  twice the source's inter-send gap, so some frames that did arrive time out
  before their report. The ratio then reads low. Such a path is under the
  alarm threshold anyway.
- **No key for the other end.** Both tags need `K_SD`, which the key cache
  holds only while it has room for the other endpoint's certificate
  (`MAX_NEIGHBOR_KEYS`). Without it the destination cannot verify or report,
  and the source judges on timeout: the route reads as lossy. That fails
  safe, but noisily on a board whose cache is smaller than the set of nodes it
  talks to, so the metric counts untaggable frames and reports separately.
- **No `boot_nonce` entropy.** A shell that passes a constant gets a repeating
  epoch across reboots, and with it replayable reports. Every current shell
  has a source (§3.1); a new one must document what it passes.
- **Seqno wrap**: 65,536 frames per epoch, and the wrap moves to `epoch + 1`
  (§3.1).

### 4.5 Tests the implementation starts from

Each is a failing test before its code, per the `tdd` skill:

1. `UnicastTracked` and `DeliveryReport` round-trip through `wire.rs`, with
   `ttl` at byte 2 of both, as in `Unicast`. A relay forwards a tracked frame
   with everything but `ttl` unchanged and `ttl` decremented.
2. With tracking on, `handle_local` emits only `UnicastTracked`, with
   consecutive seqnos per destination, a fresh epoch per row, and `epoch + 1`
   at the wrap.
3. The receiver ledger reports after 16 counted frames, or after the report
   period, and never with nothing new. The period follows the inter-arrival
   gap within 2–120 s. Its bitmap matches the seqnos counted, including
   across a wrap into `epoch + 1`.
4. The source ledger judges each seqno once. A group uncovered `timeout` after
   its *last* send is judged lost, and no earlier. **Low rate:** a lossless
   stream at 1 pkt/s and at one frame per 20 s is judged entirely received.
   A seqno leaving the ring unjudged is lost. A replayed old report changes
   nothing. A report ahead of `next_seqno` is refused and counted. **A report
   from a previous epoch (a reboot, or before a wrap) is refused and
   counted.** A new epoch's grace ends at the first valid report or at its
   deadline.
5. A report whose tag does not verify under `K_SD` is refused (authenticated
   mesh). One tagged for a different `(orig, dest)` pair, or the reverse
   direction, is refused too.
5b. A tracked frame whose data tag does not verify (header-only, junk
   payload, rewritten `seqno` or `epoch`) is delivered as today and not
   counted: no row, no bit, `highest` unmoved, and the source judges it lost.
6. The ratio decays toward unknown with the half-life when nothing is judged.
7. In `wayfinder-test`, a three-node line with the relay dropping only
   `UnicastTracked` (a test-only egress filter): the source's ratio for that
   first hop falls below 0.5 within `timeout` + 2 windows, and the alarm is
   raised.
8. Phase 2 only: in a diamond, the source's route moves off the dropping
   first hop and returns once the drop stops and the ratio has recovered. The
   source's re-flooded OGM TQ toward `dest` is the same with and without the
   factor.
8b. Phase 2 only: the dropping relay's path ages out (or is evicted from a
   full table) and is relearned; it comes back under the same factor.
9. The capacity tests (`capacity_tests.rs`) cover both ledgers and the factor
   map at capacity, with least-recent eviction. **Frames with a spoofed
   `orig` that fail the data tag never create a receiver row or evict a
   verified one.**

`sim/tests/test_delivery.py` already pins the timing rules of 3, 4 and 6
against the sim reference, and the parity test of §7.1 holds the Rust to the
same verdicts.

## 5. Observability

- **`AlarmKind::DataNotDelivered`**, `Subject::Node` (the first hop), raised
  when a slot's ratio first falls below 0.5 with at least 16 judged seqnos,
  and cleared when it rises back above 0.7. On an honest field this alarm is
  true: it is accidental loss (§3.5), and an operator wants it.
  #160 covers the dashboards' naming of new kinds.
- A management read (`add-metric`): per tracked destination, per first hop,
  the ratio, the judged count and the age of the last verdict. Also the two
  ledgers' occupancy as `TableOccupancy`, and saturating counters of refused
  reports (bad tag, wrong epoch, ahead of `next_seqno`, no row) and of
  uncounted tracked frames (bad tag, no key).
- `trace!` on each report sent or received (metadata only, per the logging
  rules). `debug!` on each alarm transition.

## 6. Relation to other designs

- **Design 36** (per-hop proof with delivery counts) is for an *outsider*
  wormhole, and it costs 8 bytes per proof round. This design is for an
  *insider* anywhere on the path, and it costs 20 bytes per data frame plus
  reports (§4.1). They do not compete, and design 36 §7 already says so.
- **Design 41** (rank by OGM reception ratio) measures the first hop's
  *control* plane for every destination, with no traffic needed. This design
  measures the *data* that flows, end to end. Design 41 fixes most of the
  accidental loss in §3.5 before any data is sent. This design catches what
  design 41 cannot see by construction: loss that is selective, or beyond the
  first hop. Both lower a path's rank; design 41 does it in what the node
  advertises, and this design only in what it selects (§3.6).
- **Design 27** (link-layer encryption) hides packet types from an outsider,
  not from an insider, who decrypts per hop. Nothing here changes.
- **`auth/pairwise.rs`'s reboot replay** needs the same per-boot value as
  §3.1's epoch. This design adds `boot_nonce` for its own use only.

## 7. The ml lane's half

None of this needs a Rust change from the ml lane:

1. **Sim reference (shipped with this doc).** `wayfinder_sim.delivery`
   computes the §3.2–§3.4 ledger from `Flow` traces, and
   `scenarios/delivery_reports.py` gives §3.5's numbers. Once the binding
   exists, a parity test runs both on the same seeds.
2. **Binding (Phase 1, out of lane, a few lines).** `PyDriver.delivery_ratios()
   -> list[(dest, neighbour, ratio, judged)]`.
3. **Features (`ml/src/.../schema.py`, schema v3).** Two per-candidate columns,
   `delivery` (ratio, 1.0 if unknown) and `delivery_judged`
   (log-scaled count). The oracle already labels around an insider
   (`oracle.withhold`), so roadmap 2.2's retrain needs no label change.
4. **Attack primitives and scenarios.** The ml lane adds to `insider.py`: an
   insider that forwards a tracked frame's header with its payload stripped
   or replaced, and one that records the reports it relays and replays them
   later (across a wrap or a source reboot). `selective_forwarding.py` gains a
   Phase 2 arm. The security engineer then adds two red-team cases on those
   primitives, **header-only/junk forwarding** and **report replay**, and
   re-judges the selective-forwarding case (roadmap S.4). It cannot be HELD
   without both.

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
- **G. Count frames by header alone, without a data tag.** 8 + 8 bytes
  cheaper. Rejected: the destination would vouch for whatever a relay sends
  under a real `(orig, seqno)`, so a selective forwarder strips the payload and
  passes (§4.2).
- **H. Persist `next_seqno` instead of an epoch.** A flash write per frame or
  per batch, on boards that must survive an unclean power cut, the same
  objection `auth/pairwise.rs` records. Rejected for `boot_nonce`.

## 9. Decisions for Ben

1. **Wire compatibility.** Two new packet types and a 64-bit `boot_nonce`
   constructor argument. A node that predates them drops `UnicastTracked`
   instead of relaying it, so a mixed mesh with tracking on loses data across
   old relays. **Recommendation:** no `BATMAN_VERSION` bump, upgrade in
   lockstep, and keep the setting off by default, as design 36 §9.1
   recommends for its own change. Every node builds from this tree. The
   alternative is a version bump, which drops *all* frames between mixed
   nodes. The per-data-frame cost is 20 bytes (12.2% of a rylr998 fragment)
   and about 30% airtime on LoRa with reports (§4.1).
2. **Phase 2 (ranking) in or out.** **Recommendation:** accept the design with
   Phase 2, scoped to `select_path` (§3.6), but build it only after Phase 1
   has run in the sim's reroute and mobility sweeps with the factor computed
   and *not applied*. The PR that turns it on quotes those sweeps' delivery
   and reroute numbers with and without it. The §3.5 honest-field numbers say
   it will also act on accidental loss, and that interacts with design 41.
3. **Lane split.** **Recommendation:** `wire.rs` and the engine are the
   routing engineer's (R.2). The data tag, the report tag, their checks and
   `boot_nonce` are the security engineer's. `delivery.rs`, the gates, the
   alarm and the metric are the routing engineer's. Order: the sim reference
   (ml, this PR) → wire + ledgers + gates + metric (routing) → tags and
   `boot_nonce` (security) → binding, features and attack primitives (ml) →
   red-team cases (security) → Phase 2 (routing).
4. **Constants.** `REPORT_EVERY_FRAMES` 16; report period
   `clamp(4 × gap, 2 s, 120 s)`; `timeout = 2 × period + 1 s`; groups of 8,
   timed from their last send; ring 64; `MIN_JUDGED` 8; `RATIO_HALF_LIFE_MS`
   60,000; alarm below 0.5 with 16 judged, clear above 0.7; data tag 8 bytes,
   report tag 16. **Recommendation:** accept them. They are configuration,
   not wire (except the two tag lengths), the sim reference pins them, and
   the Phase 1 sim run (point 2) is where they get tuned.

## 10. Key file map

- `libs/batman/src/wire.rs`: `BatmanPacketType` (add 0x0f, 0x10), new
  `BatmanUnicastTrackedPacket`, `BatmanDeliveryReportPacket` (the latter
  implementing `CredentialControlHeader`).
- `libs/batman/src/engine.rs`: `handle_unicast` matches the tracked type;
  `handle_rx` sends 0x10 to `handle_credential_control`. Phase 2:
  `select_path`, the `delivery` factor map, `set_delivery`.
  `effective_tq`, the OGM re-flood and `next_hop_unproven_ok` are not changed.
- `libs/wayfinder/src/lib.rs`: `handle_local` builds the tracked header and
  feeds the source ledger; the local-delivery path feeds the receiver ledger;
  `poll` emits due reports and judges timeouts. `link_may_tx`, the rx data
  gate and `inner_offset` gain explicit arms (§3.7). The constructor takes
  `boot_nonce`.
- `libs/wayfinder/src/delivery.rs`: both ledgers and both frame builders.
- `libs/wayfinder/src/auth/pairwise.rs`: `tag_data`/`verify_data` and
  `tag_report`/`verify_report` over `frame_tag` and `NeighborKeys::pairwise_key`.
- `libs/wayfinder-driver-core/src/lib.rs`: `RequiredProof::Tag` for both
  types.
- `libs/wayfinder-alarm`: `AlarmKind::DataNotDelivered`.
- Every shell that constructs a router (`wayfinder-driver`,
  `wayfinder-embedded-driver` and its boards, `wayfinder-tick-driver`,
  `wayfinder-py`): pass `boot_nonce`.
- `libs/wayfinder-py`: `delivery_ratios()`.
- `sim/src/wayfinder_sim/forge.py`: `PACKET_UNICAST_TRACKED`,
  `PACKET_DELIVERY_REPORT`. `sim/src/wayfinder_sim/insider.py` classifies
  only `PACKET_BCAST`, `PACKET_UNICAST` and `PACKET_MCAST` as data
  (`DATA_PACKET_TYPES`), so 0x0f must be added there or every insider
  scenario silently stops dropping tracked data; plus the two primitives of
  §7.4.
- `sim/src/wayfinder_sim/delivery.py`, `sim/scenarios/delivery_reports.py`
  (shipped): the reference ledger and §3.5's numbers.
  `sim/scenarios/selective_forwarding.py`: the Phase 2 arm.
- `libs/wayfinder-shark`: dissect both types.
