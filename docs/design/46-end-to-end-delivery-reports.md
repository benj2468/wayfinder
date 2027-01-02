# 46 — End-to-end delivery reports: a data-plane signal for the router

**Status:** Accepted, with every recommendation in §9 (Ben, 2026-12-22). Not
implemented yet; wf-7m5g tracks the PRs of §9.4. Roadmap 2.1 (ml lane). This
design is **detection only**: the signal, the alarm and the ML feature. Ranking
routes by the signal is not part of it (§3.6). §9.4 names who builds each file and
which PRs leave their author's lane. The ml lane builds the sim and model
halves (§7); the sim reference ships with this doc
(`sim/src/wayfinder_sim/delivery.py`, `sim/scenarios/delivery_reports.py`).

**Scope:**
- `libs/batman/src/wire.rs`: four new packet types, a data and a report type
  for each mesh mode: `UnicastTracked` (0x0f) and `DeliveryReport` (0x10) on
  an authenticated mesh, `UnicastTrackedOpen` (0x11) and `DeliveryReportOpen`
  (0x12), with no tag, on an open one (§3.1, §3.3).
- `libs/batman/src/engine.rs`: relay both data types in `handle_unicast`, and
  route both report types the same way (§3.7).
- `libs/wayfinder`: a new `delivery.rs` holding both ledgers and building both
  frames (§3.2–§3.4, §3.7), the packet-type gates (§3.7), the alarm detectors
  and metric accessor (§5), the per-link `track_data` bit in `LinkFeatures`,
  and a one-shot setter for the node's boot epoch (§3.1).
- `libs/interfaces/src/lib.rs`: two capacity fields in `define_profile!`
  (`tracked_dests`, `reporting_sources`), **optional and 0 when omitted**, so
  no board file and no driver shell's profile changes. Only the host profile
  (`libs/wayfinder/src/lib.rs`) and the tests that need rows set them (§3.2).
- `libs/wayfinder/src/auth/end_to_end.rs`: the data and report tags, both
  `wayfinder_auth::frame_tag` under the existing pairwise key (§3.1, §3.3).
- `libs/wayfinder-driver-core`: `RequiredProof::Tag` arms for the four types,
  which must land with the wire types (`required_proof` matches every
  `BatmanPacketType` with no wildcard, so adding a variant without its arm
  does not compile), and the oversize check in `plan_dispatch` (§3.7, §4.1).
- The sites outside `libs/wayfinder` that spell out all of `CentralRouter`'s
  const generics gain the two new ones: `libs/wayfinder-driver/src/driver.rs`
  (4), `libs/wayfinder-server/src/adapter.rs` (4) and `router_handle.rs` (3),
  and `libs/wayfinder-embedded-driver/src/lib.rs` (1). Mechanical: each impl
  takes two more `const` parameters and passes them through (§3.2, §9.4).
- `libs/wayfinder-alarm`: two `AlarmKind`s (§5).
- `bins/wayfinder-tap`: a boot-counter file bound to the node's identity, read,
  advanced and written before the router is started (§3.1). No board takes a
  counter or a flash region: every board today is a relay with no local
  egress (§3.1).
- `libs/wayfinder-tick-driver` and `libs/wayfinder-py`: pass the epoch through
  from the caller, and one read-only binding for the ledger (§7).
- The management read (protos, server, client, TUI) for §5's metric.
- `libs/wayfinder-shark`, `sim/src/wayfinder_sim/forge.py`,
  `sim/src/wayfinder_sim/insider.py`: the four packet types.

**Not touched:** `select_path` and every ranking rule (§3.6), the OGM and its
TVLVs, Trickle, path ageing, the next-hop proof (design 36), link symmetry and
OgmEcho (designs 30 and 41), the hop-by-hop directed trailer, multicast, the
`LinkT`/`FrameIo` surface, and every board file.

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

(Measured again on 2026-12-25, on `main` at `d24e56e` over four OGM schedules:
the selective forwarder now lets a median of 0.447 through. Since #514 the
team's route alternates between two relays, honest or not, so the captured one
is handed about half the packets. It still takes everything it is handed.
wf-dt0k has the cause and why it is left alone; `selective_forwarding.py` has
the table.)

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
  feature set (roadmap 2.2's retrain is its consumer).

Non-goals:
- **Changing a route.** Ranking paths by the ratio is not in this design. It
  comes back as its own proposal with measurements (§3.6, §9.2).
- **Locating the attacker.** A source learns that data sent via neighbour N
  to D did not arrive. It does not learn which hop beyond N dropped it.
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
> the frame's `(epoch, seqno)` (§3.3); an `(epoch, seqno)` pair is never
> reused under one pairwise key; and the epoch only increases, so a
> destination that holds a row for the source can tell a replay from an older
> boot (§3.1; the one exception, a host whose counter file is lost, restarts at
> a random value, and §3.1 states what that costs). Everything
> else a relay can do (drop, delay, rewrite, replay) can only turn a verdict
> into "lost".

### 3.1 The tracked unicast header

A tracked data frame needs a source, a sequence number that names it, and,
on an authenticated mesh, a tag only the two endpoints can make. The current
unicast header has none of these (`BatmanUnicastPacket`: type, version, ttl,
dest).

There are two layouts, one per mesh mode, told apart by packet type:

```
UnicastTracked (0x0f), authenticated mesh, 31 bytes, then the payload
  packet_type u8       = 0x0f
  version     u8       = BATMAN_VERSION
  ttl         u8       byte 2, as in Unicast: relays decrement it in place
  dest        Mac      the final destination
  orig        Mac      the source node
  epoch       u32      big-endian, the source's boot epoch (below)
  seqno       u32      big-endian, per (orig, dest) row within the epoch (below)
  tag         [u8; 8]  end-to-end data tag (below)

UnicastTrackedOpen (0x11), open mesh, 23 bytes, then the payload
  the same first seven fields, and no tag
```

`UnicastTracked` is 1 + 1 + 1 + 6 + 6 + 4 + 4 + 8 = 31 bytes, **22 more than
`Unicast`** (9 bytes): 12.4% of a 178-byte rylr998 fragment (`FRAG_PAYLOAD`,
`libs/rylr998/src/frag.rs`). `UnicastTrackedOpen` is 23 bytes, **14 more**:
7.9% of a fragment. Both are routed exactly like `Unicast`: `handle_unicast`
matches all three types, and a relay changes only `ttl`. They are separate
types rather than a version bump of `Unicast`, so they parse side by side
during an upgrade (§9.1). §4.1 ("Header width") gives what each field costs
and what narrowing it further would cost.

**Why the open mesh has its own type.** With no keys the tag cannot be made
or checked, so on an open mesh it detects nothing (§4.2) and is dead weight.
The layout is named by the packet type rather than implied by the
receiver's own mode, so a relay, the dissector and a destination part-way
through a `SetAuth` all parse a frame without knowing the sender's mode. A
node sends 0x0f exactly when it has a trust anchor and 0x11 exactly when it
has none, and likewise 0x10 and 0x12 for reports (§3.3). A destination with
a trust anchor never counts a 0x11, and a source with one never applies a
0x12: it is
delivered as an untracked unicast is today and reads as lost at its source.
So a relay on an authenticated mesh that rewrites 0x0f to 0x11 and strips
the tag gains nothing, the same as one that corrupts the tag (test 5b).

**A trust-anchor change clears both ledgers.** While a node is open, its
rows were built from untagged 0x11 and 0x12 frames, which anyone can forge,
including a far-ahead `highest`. That is fine on an open mesh, which claims
nothing (§4.2), but such a row must not survive into authenticated state,
where a valid 0x10 tag would then carry an unauthenticated `highest`. So
when `SetAuth` installs, replaces or removes a trust anchor, `CentralRouter`
clears the receiver ledger and the source ledger together, in the same call
that swaps `auth`. Pending seqnos are dropped unjudged, as on eviction
(§4.1), and the next frame each way starts a fresh row under the new mode.

The source takes **no new epoch** then, for two reasons. Clearing the source
ledger counts as evicting every row, so `seqno_floor` rises to the highest
`next_seqno` among them (§3.1, "Epoch"), and every row created afterwards
starts above every seqno used this boot: no `(epoch, seqno)` repeats under
any key, including an anchor removed and then reinstalled within one boot.
And a new epoch would need a durable write in mid-run, which the `no_std`
router cannot make (§4.1, "Header width", the 16-bit `seqno` row). A
destination whose own anchor did not change keeps its row for this source,
and that does no harm: the source's next seqno is above `seqno_floor`, so
above anything the row has counted, and it advances the row as a jump
(§3.3, "Window"). Test 5d pins this.

**Data tag.** `tag = frame_tag(K_SD, (epoch << 32) | seqno, "wf-dt" ‖
version ‖ orig ‖ dest, payload)[..8]`. `frame_tag` is
`wayfinder_auth::frame_tag` (`libs/wayfinder-auth/src/pairwise.rs`: keyed
BLAKE2s, length-prefixed context), so this is no new construction. `K_SD` is
the pairwise key the two endpoints already derive from each other's
certificates; `OgmAuth::cache_neighbor` caches it for every originator whose
OGM verified, not only one-hop neighbours. The context carries `orig`, so an
`S→D` tag never verifies as a `D→S` one (the reflection `frame_tag`'s doc warns
of), and the domain string separates it from the directed-frame tag, the proof
response and the report tag (§3.3), the same separation `auth/mod.rs`
documents. The packet type is not in the context, and need not be: each mesh
mode has exactly one tagged type per role (0x0f for data, 0x10 for reports;
the open types carry no tag), so `"wf-dt"` and `"wf-dr"` already name the
role. A later design that adds a second tagged type for either role must put
the type in the context. The `ttl` is left out because relays decrement it.
Only the two endpoints compute it: one BLAKE2s pass over the payload at the source and one
at the destination, none at a relay.

**Why 8 bytes, and not 4.** The tag is the full 16-byte `frame_tag`
truncated to 8. A forged data tag does not deliver anything (the payload is
delivered whether or not the tag verifies, below), so what decides its width
is what one *verified* frame can do to the destination's ledger. That is
more than one bit. The forger chooses `epoch` and `seqno`, and §3.3 resets a
row at once on a verified frame of a newer epoch:

- One forgery naming `epoch = 0xFFFF_FFFF` makes the destination refuse
  every live frame from that source as older (§3.3, "Epoch"). Once it
  verifies, it is a recording anyone can replay, so the row is re-taken after
  every release, and the source's epoch can never pass it. Every first hop
  the source uses reads lost, `DataNotDelivered` fires against honest
  neighbours, and it lasts until `K_SD` changes, which means new
  certificates.
- One forgery naming a far-ahead `seqno` in the current epoch does the same
  more slowly: `highest` jumps, the source refuses every report at or ahead
  of `next_seqno` (§3.3, "Replay"), and a replay of the forgery jumps the row
  again after each release.

Each guess is one online, multi-hop frame, counted at the destination as a
bad tag (§5). At 4 bytes the expected cost is 2³² guesses, **paid once**, for
a false "lost" on one `(source, destination)` pair that lasts until the
certificates are renewed: about 50 days at 1,000 frames/s over UDP, a few
days for a member that can push 10,000. At 8 bytes it is 2⁶⁴, which no member
reaches. A false alarm that one patient member can pin on for good is the
harm §9.3(a) argues the persisted counter against, so the tag is 8 bytes.
§4.1 ("Header width") gives the 4-byte option with this price, and the rule
it would need, and §9.6 puts it to Ben.

The report keeps the full 16 bytes: it is rare (§3.3), and one forged report
credits up to 64 seqnos at once. Design 27's ICV is the other point of
comparison: a forged ICV delivers the attacker's payload, which a forged data
tag here never does. On an open mesh neither carries a tag: data goes as
`UnicastTrackedOpen` and reports as `DeliveryReportOpen` (§3.3).

**Comparing the truncated tag.** `verify_frame_tag` compares a whole
`[u8; TAG_LEN]`, so the data tag needs its own check:
`verify_data_tag` recomputes the 16-byte `frame_tag` and compares its first 8
bytes with the received 8 using `subtle::ConstantTimeEq` on the two `[u8; 8]`
arrays, never `==` on a slice, the same constant-time comparison #221 uses
for design 27's ICV. Test 5c (§4.5) pins vectors for both contexts.

**The destination counts only a frame whose tag verifies.** A frame that fails
is delivered or dropped exactly as an untracked unicast is today, but it never
touches the receiver ledger: it does not create a row, set a bit or move
`highest`. So a relay that forwards a header-only or junk-payload frame under
a real `(orig, seqno)` earns no "received", and an off-path member that
injects a far-ahead `seqno` moves nothing.

**Epoch.** `K_SD` is static for the life of the two certificates, and a
sequence number kept in RAM restarts at a reboot. Without more, `(seqno)`
would repeat under one key, and a frame or report recorded in one boot would
verify in the next (§4.2). The epoch makes `(epoch, seqno)` unique per key
*and ordered*, so the destination never has to guess which of two epochs is
the live one:

- **`epoch` is the source's boot counter**, a `u32` that increases by at least
  one at every boot and is persisted (below). It is router-wide, not per row,
  and needs no key, so it is the same on an open mesh.
- **`seqno` never repeats within an epoch for one destination.** Each row
  counts up from where it starts, and never wraps: at 2³² frames in one boot
  (14 years at 10 pkt/s) the source stops tracking until it reboots, and the
  metric says so (§4.4). A row created for a destination, including one
  re-created after eviction, starts at the router's `seqno_floor`: the
  highest `next_seqno` of any row evicted this boot. A destination's earlier
  row was evicted, so its last seqno is at or below the floor, and the new
  row never reuses one.
- **The boot counter is read, advanced and durably written by the shell
  before it starts the router**, and handed over through
  `CentralRouter::set_boot_epoch(u32)`. The router starts with no epoch
  (`None`), and the setter takes effect once: a second call is refused and
  logged at `error!`, because two epochs in one boot would break the
  ordering below. A setter rather than a constructor argument, so that no
  shell that does not track (every board, the async test driver) has to
  construct the router differently; those shells change only in the generic
  lists of §3.2. It is used only after the write has completed: a crash between
  the write and its use skips a value, which is harmless, and nothing ever
  reuses one. A host shell (`wayfinder-tap`) advances it at every boot, whether
  or not any link tracks, because tracking is a per-link setting that can be
  turned on at runtime (below), and an epoch has to exist before the first
  tracked frame. The cost is one 36-byte file write per boot. A shell with no
  durable store (every board) never sets one. With no epoch the node sends no tracked
  frames of its own (plain `Unicast`, so a frame sent before the setter runs
  is simply untracked); it still relays them, and still counts and reports on
  frames addressed to it. The metric of §5 says so, so the operator knows its
  own traffic is unwatched.
- **The counter is bound to the identity, and fails closed.** Write-then-use
  covers a crash, not a store that is lost while the identity survives (a
  restored backup, a recreated volume, a deleted file). A counter that went
  backwards would reuse epochs under the same `K_SD`, and recorded reports for
  them would verify again. So the stored record is `(identity public key,
  value)`, and at startup the shell:
  1. finds a record bound to this identity's key: it writes `value + 1`, and
     uses it once the write completes;
  2. finds a record it cannot read: it sets no epoch and raises
     `AlarmKind::DeliveryEpochLost` (§5). It never starts again from 0. The
     record is left as it is for the operator to look at; the way back is to
     delete it and restart, which is then case 3;
     - **A record bound to another key is not lost (changed while building).**
       It is what installing a new identity leaves behind, which every host
       that enrolls with a new seed does, so failing closed there would stop
       tracking on it for good. The shell takes the larger of the recorded
       value plus one and a random start as in case 3, and binds the record to
       the new key. So nothing this store handed out comes round again, even
       if the old identity is installed again, and a new key with a past on
       another disk is no worse off than in case 3. Merging the PR that adds
       the counter accepts this;
  3. finds no record: this is a **first boot** for the counter, and what it
     starts at depends on whether a lost record can be told apart from one
     that never existed:
     - If the node minted its identity in this same boot
       (`wayfinder-tap`'s generated management seed), no earlier epoch can
       exist under this key. It starts at 1.
     - Otherwise (a host whose seed an operator provisioned), the shell cannot
       tell a first boot from a deleted file, and failing closed here would
       fail every new deployment. It starts at a uniformly random value in
       `[1, 2³¹)` and logs at `info!` that the counter was created. An earlier
       run under this key used a contiguous run of values from its own random
       or unit start, so the two overlap with probability about `(boots before
       + boots after) / 2³¹`: 10⁻⁵ for 10,000 boots each. If they do not
       overlap, no epoch is reused. If the new start is *below* an epoch a
       destination still holds a row for, that destination refuses the live
       frames as older until the row is released (§3.3), which reads as lost
       on every first hop: the safe direction, and it is visible.

       **That 120 s holds only with no attacker.** If the old run also
       started at random, the new run lands *below* the old run's epochs
       about half the time. (If the old run started at 1, because the node
       minted its identity then, a random restart in `[1, 2³¹)` almost always
       lands above it, so the exposure is smaller there.) When it lands
       below, every recording of the old run's frames to a destination names
       a *newer* epoch than the live source. A
       member holding one replays it, the row resets to the old epoch at once
       (§3.3, "Epoch"), and the live frames are refused as older again, while
       the source is sending. Replayed forward, and re-created after each
       release, the recording holds that row the way §4.4's replay bound
       says: sustained, for as long as the member keeps replaying. The cost is
       a sustained false "lost" on every first hop of a source that did
       nothing wrong, to every destination the member holds a recording for.
       No alarm fires, because nothing distinguishes this boot from a first
       one. The way out is a new identity, which changes every `K_SD`. This
       is the price of not failing closed on a provisioned host; §9.3 puts it
       in front of Ben, and §8.K is why a wall-clock start does not remove it.
- **Where the counter lives.**
  - A host (`wayfinder-tap`): a small file beside `runtime_state_path`,
    written through `wayfinder-storage`'s `FileStore` (atomic rename).
  - The tick driver and the sim: the caller passes it, and the sim's node
    reboot advances it.
  - **A board today: nowhere.** Every board in the tree is a radio relay with
    no local egress (`wayfinder-embedded-driver`: "there is no local host
    device"), so it never originates tracked data and is never the
    destination of any. Its shell never calls `set_boot_epoch`, its capacity
    profile omits the two new fields and so has 0 rows in both ledgers
    (§3.2), and it takes no flash region. A relay forwards both packet types
    with no ledger state (§3.7).
  - **Code on a board, not only statics.** A missing epoch is a runtime
    value, so on its own it would leave the ledgers, the report builder and
    `verify_data_tag` linked into every board image. So every ledger path is
    behind a branch on the profile's const capacity (`if MAX_TRACKED_DESTS == 0`
    / `MAX_REPORTING_SOURCES == 0`), which LTO folds away. What a board keeps is
    the relay arms only: `handle_unicast` matching all four types. The implementing PR quotes `.text + .rodata`
    at `--release` before and after for `wayfinder-wl55jc` and
    `wayfinder-stm32f411`; the WL55 has no flash to spare (#75, design 28).
  - **A board that gains local egress** cannot use this design's counter as
    it stands: an A/B `FlashStore` write per boot erases a flash page every
    boot. It needs its own counter design, filed with that board's work (wf-s9gc).

- **Why a persisted counter and not a random per-boot value.** A random epoch
  needs no flash, but the destination cannot tell a new random epoch from an
  old one recorded and replayed, so a replayed old frame could take over its
  row (§8, alternatives I and J). A counter that only increases lets the
  destination refuse every older epoch outright. The same counter would also
  close the reboot replay `auth/pairwise.rs` documents for the directed
  counter, which it says needs "a per-boot epoch"; that is a separate change
  and not part of this design.

**Per link, never per flow.** Tracking is switched on per interface, by a
`track_data` bit beside `tx_data`/`rx_data` in that interface's
`LinkFeatures` (`libs/wayfinder/src/features.rs`), default off. The source
decides it in `handle_local`, from the one interface the frame will leave on,
and then sends it there and nowhere else. Nothing else decides it: not the
destination, not the payload, not a sample. So on every `(destination, first
hop, interface)` either every frame is tracked or none is.

**Which interface, in every branch.** Today `handle_local` resolves only the
next hop, and the shell asks `get_egress_interface(now, next_hop)` in a
separate call when it dispatches (`plan_dispatch`, `Egress::Auto`). With
tracking, `handle_local` makes that same call itself, once, right after
`resolve_next_hop`, and the answer decides both the type and the egress:

| `get_egress_interface(now, next_hop)` answers through | interface that decides |
|---|---|
| `interface_to_neighbor(next_hop)`: link evidence for the next hop (this includes `dest` itself when `dest` is the next hop) | that interface |
| the interface toward the next hop's own next hop (`batman.next_hop`), when the next hop has no link evidence of its own | that interface |
| the `ident_table` fallback, no link evidence at all (this includes `resolve_next_hop`'s unrouted fallback, where the next hop is `dest` itself with no route) | the last-seen interface it names |
| `None` | no interface: the frame goes as plain `Unicast` and takes no seqno. `plan_dispatch` would drop it anyway (no egress), so nothing is lost |

In every row it is the interface the frame would leave on today, so tracking
follows the existing egress choice and changes none of it.
`EgressInterface::All` is returned only for `Mac::BROADCAST`, which never
reaches this path.

**The type and the egress cannot disagree.** If `handle_local` chose the type
and the shell then resolved the egress separately, a keep-alive miss between
the two calls could move `interface_to_neighbor` (the case
`handle_local_switches_to_live_alternate_after_keepalive_miss` pins), and a
frame built tracked would leave on an untracked link, or the reverse. So
`handle_local` returns the interface it resolved with the frame, for every
unicast it builds on a node with an epoch set, tracked or not, and the shell
dispatches that frame as `Egress::Iface(i)` instead of `Egress::Auto`. That
moves the existing lookup earlier; it adds none. The next frame resolves
afresh, so a route that moved takes effect one frame later, as it does today.
A node with no epoch keeps `Egress::Auto`, so a shell that never tracks
(every board) is unchanged.

**`handle_local` consults the transmit gate itself.** `Egress::Iface`
bypasses the per-link transmit gate on purpose: its contract
(`libs/wayfinder-driver-core/src/lib.rs`, the `Iface` variant) is that the
emitter has already consulted the gate, which is how per-link OGM emission
uses it, and `plan_dispatch`'s `Iface` arm calls no `link_may_tx`. Only the
`Auto` arm gates. So a frame pinned to `i` would leave on a `tx_data`-off
link that today's `Auto` path refuses. The pinned path keeps that contract
rather than changing it: right after resolving `i`, and **before** it takes a
seqno or builds a header, `handle_local` asks `link_may_tx(i, Unicast)` and,
if the link does not carry data, refuses the frame with a new
`LocalSendError::TxGated`, tracked type or not. That is the same outcome as
today, where `Auto`'s gate drops it in `plan_dispatch`, only decided one call
earlier and reported to the shell instead of logged as a trace drop. Two
things follow: no seqno is ever void because of the gate, so the gate never
shows up as a gap the ledger must explain; and `Egress::Iface` keeps the one
meaning per-link OGM emission depends on. The alternative, a gate inside the
`Iface` arm or a gated `Iface` variant, changes a documented driver-core
contract for every caller to serve one, and would re-gate OGMs their
emitter already gated. Test 2c pins the choice, the pinning and the gate.

That is what keeps §3.1's reason for refusing per-flow choice intact. If a
source tracked some frames of a flow and not others, an insider could tell
them apart by type, drop only the untracked ones, and the flow's ratio would
read perfect while the flow lost data. Per link, a slot's ratio covers every
frame the source sent through that first hop on a tracked interface, so it cannot be made to read
better than the delivery it measures. What an insider *can* do is §4.2's
per-link bullet: drop freely on links the operator chose not to watch, which
is the configuration's choice, and try to move a watched flow onto an
unwatched link. The second is the real cost of per-link scope, and §4.2
states it with what the metric shows.

A per-medium setting would be the same thing with coarser keys, so the
interface is the unit: it is what `LinkFeatures` already configures, at
startup and over `SetConfig`. The destination has no setting of its own. It
counts every verified tracked frame it receives and reports over whatever
the reverse route is, because a destination that withheld reports would
make its sources read lost.

What per-link scope saves is the bytes on the **source's first hop**, and
only there: the header travels end to end, so a flow that leaves on a
tracked UDP link and crosses a LoRa hop further on still pays the 22 bytes on
that LoRa hop, and its reports pay on whatever links the reverse route uses.
It does what is asked of it on a mesh whose LoRa nodes originate their own
traffic onto LoRa (tracking off there) and whose hosts talk over UDP or a VPN
(tracking on there). A mixed path is either tracked over its LoRa hops or not
tracked, at its source's choice. A relay cannot strip the header on entry to
LoRa, because the destination could then not count the frame.

A frame to a destination whose `K_SD` the source does not hold is still sent
tracked, with a zero tag; the destination cannot verify it and does not count
it, so it reads as lost (§4.4).

### 3.2 The source ledger

`CentralRouter` keeps up to `MAX_TRACKED_DESTS` rows (capacity-profile
constant: 16 on a host, 0 on every board today, §3.1), one per destination
it is sending to, least-recently-sent evicted.

**The container, and a capacity of 0.** Both ledgers are a
`heapless::Vec<Row, N>` searched linearly by MAC, never a `heapless`
`IndexMap`/`FnvIndexMap`: `IndexMap::new` asserts `N > 1` and a power of two
at compile time (heapless 0.9, `index_map.rs`), so a zero-row board profile
would not build. A `Vec<_, 0>` builds, holds nothing and every lookup misses.
A linear scan over at most 32 six-byte keys per data frame is cheaper than
the frame's own BLAKE2s pass. Neither capacity has to be a power of two. The
two fields reach `CentralRouter` as two more const generics through
`router_for!`, and their `define_profile!` arm treats them as optional with
a default of 0 (`tracked_dests`, `reporting_sources`), so no board's profile
file changes. That does not keep the shells out: twelve generic impls in
`wayfinder-driver`, `wayfinder-server` and `wayfinder-embedded-driver` spell
out all eleven of today's const generics, and each must take the two new
ones as parameters. Binding them to the struct's defaults instead would fix
one value for both the host (16 and 32 rows) and the boards (0), which
cannot be right for both. A Cargo feature choosing the capacity is ruled out
for the reason the root `CLAUDE.md` gives for logging features: features are
additive, so one shell naming it would turn the rows on in every board
downstream. So the generics stay, and PR A carries the twelve mechanical
edits (§9.4).

One row:

```
dest            Mac
row_start       u32          the row's first seqno (§3.1, `seqno_floor`)
next_seqno      u32
first_hops      [Mac; 4]     the first hops this row has used, one per slot
sent_ring       [u2; 64]     per seqno of the last 64: its first_hops slot
judged          u64          per seqno of the last 64: judged yet
group_last_ms   [u32; 8]     send time of the *last* seqno sent into each group of 8
gap_ms          u32          EWMA of this row's inter-send gap (weight 1/8)
last_sent_ms    u32          for eviction, and for the gap
settled         u64          per seqno of the last 64: in `delivered` already
per slot ×4:    ratio u8 (0..=255 = 0..1, 255 also "unknown"),
                window_n u8, window_rx u8, judged u16, last_fold_ms u32,
                alarmed bool,
                last_sent_ms u32,
                first_seqno u32, sent u32, delivered u32   (running totals, below)
```

As built, a row is 248 bytes with its padding, so a host's 16 rows cost
3,968 bytes; a board has none (§3.1). The router adds
`boot_epoch` and `seqno_floor` once (8 bytes). The epoch is router-wide, so a
row has none of its own.


`handle_local` already resolves the next hop before building the header. It
now also takes `seqno = row.next_seqno++`, records the first hop's slot in
`sent_ring[seqno % 64]`, clears its `judged` bit and sets
`group_last_ms[(seqno / 8) % 8] = now`. A frame dropped before a next hop is
chosen (no route) takes no seqno and is not tracked.

**Running totals (added while building).** The ratio answers "is this first hop
delivering now", and forgets. Finding *which* relay drops traffic needs the
opposite: how many frames went in and how many came out, summed over many flows
(`wayfinder_ml.insider_locate`, wf-cnt2). So each slot also counts the frames
`sent` and `delivered` since `first_seqno`, and each receiver row (§3.3) counts
the frames `received` since its own `first_seqno`. A count restarts when its
row or slot is replaced, and the changed `first_seqno` (or epoch) shows it.

| option | cost | what it gives |
|---|---|---|
| **counts at both ends (recommended, and built)** | 56 bytes per source row, 8 per receiver row, host only; nothing on the wire or on a board | the best evidence simulated (`ml/README.md`, re-measured at 6e0c9223 for wf-g1he): catches 98–100% of selective forwarders and 92–98% of grayholes, and blames an honest relay in 5–35% of attacked meshes |
| the source's counts only | 56 bytes per source row | a lost report reads as lost data: catches 88–100%, and blames an honest relay in 41–62% |
| none | nothing | the detector has only the ratio, which forgets |

Merging the PR that adds `delivery.rs` accepts the first option.

**Old stamps.** A `Millis` orders two instants only while they are less than
24.8 days apart, and a host is up for longer. The source ledger holds every kept
stamp at one day old, past which no rule here tells ages apart; the receiver
ledger releases a quiet row at 120 s and asks its shell to wake for it.

### 3.3 The report

The destination keeps up to `MAX_REPORTING_SOURCES` rows (32 on a host, 0 on
every board today, §3.1), one per source it is receiving from, in the same
kind of container as the source ledger (§3.2):

```
orig               Mac
epoch              u32   the source's boot epoch this row counts
highest            u32   highest seqno counted (plain comparison, §3.1: no wrap)
bitmap             u64   bit i set = seqno (highest - i) counted
since_report       u8    frames counted since the last report
first_unreported_ms u32  when the oldest of those arrived
last_advanced_ms   u32   when `highest` last advanced
gap_ms             u32   EWMA of the inter-arrival gap (weight 1/8)
first_seqno        u32   the seqno the running total started at (§3.2)
received           u32   distinct frames counted since
```

As built, a row is 48 bytes with its padding, 1,536 for a host's 32. Rules:

- **A row is created only by a frame whose data tag verifies** (§3.1).
  A spoofed `orig` cannot verify, so it can neither create a row nor displace
  one.
- **A destination counts and reports whether or not it tracks anything
  itself**, with no setting of its own. Tracking is the source's choice, and
  a source judges "no report" as lost (§3.4), so a destination that stayed
  silent until configured would make every honest relay on the way look
  lossy. What a stranger can cost a host on an open mesh is bounded: 32 rows,
  and at most one 31-byte report per frame it sends.
- **A row is protected from eviction only while `highest` has advanced
  within its last report period.** Only a frame above `highest` advances it,
  and within a row the live source created, only the live source can send
  one (below, "Window"). Setting a bit behind `highest`, which a replayed
  frame can do, does not protect a row. A newcomer that finds every row
  protected is not counted, and reads as lost at its source (the safe
  direction). Otherwise it evicts the least-recently-advanced row.
- **A row whose `highest` has not advanced for `REPORT_MAX_MS` (120 s) is
  released**, once any report it owes has gone out. A quiet source holds
  nothing, and a source whose epoch went backwards (§3.1, a lost host
  counter) has its live frames refused only until then: its next frame
  creates a fresh row at its new epoch. A source slower than one frame per
  120 s gets a fresh row per frame, which still reports each frame once the
  period has passed.
- **Epoch.** A verified frame of a *newer* epoch than the row's is the
  source's reboot: the row resets to it (`highest` = its seqno, bitmap = its
  bit) at once. One of an *older* epoch is a replay from a previous boot: it
  is refused and counted (§5), and the row is untouched. There is nothing to
  wait for and nothing to guess, because only the source can make a verified
  frame and its epochs only increase (§3.1).
- **Window.** Within the row's epoch, a verified seqno above `highest` (plain
  comparison) advances it, shifting the bitmap; one at or below sets its bit
  if it is within the 64, and anything older changes nothing. Seqnos only
  increase within an epoch, so in a row the live source created a replayed
  frame is always behind and can never move `highest`. (That rests on no
  member being able to make a verified frame the source never sent, which is
  what the 8-byte data tag buys, §3.1.) The exception is a
  row a replay created, at a destination that held none for that source: the
  replayer can then advance it with later frames of the same recording, in
  order. That is the one way a replay holds a row; a release does not end it, since the recording can create the row again (§4.4). In a
  row the live source created, a jump is the source's own: the frames in between
  were lost, or (a row the source re-created at `seqno_floor`) were never
  sent to this destination, and the source ignores bits for seqnos it does not
  hold (§3.3, "Replay").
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
  highest     u32      big-endian
  bitmap      u64      big-endian
  tag         [u8; 16] end-to-end report tag
```

1 + 1 + 1 + 6 + 6 + 4 + 4 + 8 + 16 = 47 bytes. On an open mesh the report is
`DeliveryReportOpen` (0x12): the same first eight fields and no tag, 31
bytes. A zero tag there would detect nothing (§4.2) and costs 16 bytes per
report, which on LoRa is 61 ms of a 308 ms report at SF9, about 2.6% of an
untracked frame's airtime at one report per four frames (§4.1).

`tag = frame_tag(K_SD, (epoch << 32) | highest, "wf-dr" ‖ version ‖ orig ‖
dest, bitmap)`, the full 16 bytes, compared with `verify_frame_tag` in
constant time. On an authenticated mesh the report also carries the normal
hop-by-hop directed trailer (24 bytes), like any directed frame, so it is
71 bytes on the air per hop.

**Replay.** A report is bound to `(epoch, highest)`. The source refuses, and
counts (§5), a report whose epoch is not its own `boot_epoch` (one recorded
before a reboot), and one whose `highest` is at or ahead of the row's
`next_seqno`. It applies a report's bits only to seqnos in
`[row_start, next_seqno)` that are still in the ring, so a report recorded
for an earlier row to the same destination this boot covers nothing. Within a
row, each seqno is judged once (§3.4), so a replayed report either covers
seqnos already judged, which changes nothing, or is a genuine late report.

### 3.4 Judging

The source judges each seqno once, at the first of:

1. **A report with a valid tag that covers it**: received if its bit is set,
   lost if not.
2. **Its group's timeout**: still unjudged `timeout` after the *last* send into
   its group of 8, `timeout = 4 × period + 1 s` with `period` computed as in
   §3.3 from the row's own `gap_ms`. Lost. Timing a group from its last frame
   errs late, never early: no frame is past its deadline before a report could
   have covered it, at any rate. The report's worst case is one period after
   the frame arrives plus the trip back; the second period absorbs a
   destination whose inter-arrival gap runs up to twice the source's
   inter-send gap (loss up to 50%), and the 1 s covers the trip. The other two
   absorb reports that are themselves lost: with two periods, as this rule
   first had, losing two in a row on a flow that delivered everything read as a
   dropper (wf-qn7w, measured in §3.5).
3. **Leaving the ring**: when `seqno + 64` is sent and `seqno` is still
   unjudged. Lost. A report's bitmap covers 64 seqnos, so nothing older could
   be covered anyway. It bounds an honest flow: verdicts stay correct while
   `rate × (report trip + 16 / rate) < 64`, that is, `rate × trip < 48` (48
   pkt/s at a 1 s round trip). Above that, honest frames are judged lost here.
   Counting them "unknown" instead would let an insider that drops every report
   go unjudged at high rates, so the ring judges them lost and the limit is
   stated.

The timeout rule is what makes the signal hard to evade. An insider that
drops the data, the reports or both produces the same verdict: lost. It
cannot produce a "received" (§3, the invariant). The verdict lands on the
*forward* first hop, which a report-path insider need not be on, so a lost
verdict says "the data via N, or its reports back, did not arrive", not "N
dropped it" (§4.2).

Verdicts accumulate per first-hop slot. Each `MIN_JUDGED` (8) fold into the
slot's ratio, `ratio ← decayed/2 + window/2`, where `decayed` is the previous
ratio moved toward "unknown" (1.0) with a 60 s half-life
(`RATIO_HALF_LIFE_MS`) for the time since the last fold. That keeps an old
verdict from following a neighbour forever once traffic stops flowing through
it (test 6). An unknown ratio reads as 1.0 everywhere it is used.

The first window folds like any other, from 1.0. A report's frames are judged
oldest first, so the newest window always weighs the most.

**A late report corrects the running total, never the ratio.** A frame judged
lost by its timeout may still be covered by a report that comes later. It did
arrive, so `delivered` counts it, once. The ratio and the alarm keep the first
verdict.

**How long detection takes.** About `timeout` + one group's span + one more
window, because the EWMA needs a second bad window to fall from 1.0 below 0.5.
At 1 pkt/s that is 17 + 7 + 8 = 32 s; at one frame per 20 s, 321 + 140 + 160 s,
about 10 min. Above about 7 pkt/s a frame leaves the ring (rule 3) before its
timeout, so at 10 pkt/s two windows take 6.4 + 1.6 = 8 s. A dropper that lets
some frames through is often caught sooner, by reports that deny the rest.

### 3.5 What the sim reference says

`sim/src/wayfinder_sim/delivery.py` replays §3.2–§3.4 over the simulator's
per-packet traces (`Flow.sent`, `Flow.hops` for each packet's first hop,
`Flow.received`), and `sim/scenarios/delivery_reports.py` produces every
number below (`uv run --group sim python sim/scenarios/delivery_reports.py`,
about 6 min). It is deterministic per seed, and `sim/tests/test_delivery.py`
pins its rules. It assumes a lossless report path with a 0.2 s trip. A lost
report can only turn a verdict into "lost", so *detection* would be no
slower. The honest-field result is the one that leans on the assumption, so the
script also reads the real router on the same fields, whose reports cross the
same lossy links as the data. An adversarial return path would lower those
ratios, and §4.2's report-path insider lowers them on purpose. Any later ranking
proposal's sweep (§3.6) must carry reports over the simulated reverse route.

**The simulator's insider only drops.** It does not forward header-only or
junk frames and does not replay reports, so these numbers say nothing about
those evasions. The tags of §3.1 and §3.3 are what refuse them, tests 5 and
5b (§4.5) are where that is checked, and §7.4 adds both to the red-team
battery.

- **Captured relay, `selective_forwarding.py`, seeds 0–9.** The selective
  forwarder was flagged 3.8–9.8 s after onset, the grayhole (50%) after
  5.1–12.7 s. The blackhole was flagged after 3.1–4.4 s on 5 seeds. On the
  other 5 there was too little to judge: it drops adverts too, so the route
  had left it before onset (seeds 4 and 5) or within 2.4 s (seeds 2, 6 and 7,
  12 to 14 frames lost of 600). No alarm was raised against any other first hop
  in the 40 runs, and none in the 10 honest runs (about 1,000 windows).
- **Honest drawn fields, `reroute_sweep.py`'s `RANGES` and flow pick,
  seeds 0–39** (39 usable fields, 5 pkt/s from 20 s to 100 s, adverts only,
  nothing failed). 64 of 1,910 windows (3.4%), on 8 fields, fell below 0.5,
  and the alarm rose on 6 fields. Of the 23 fields that delivered ≥ 90%
  overall, one had a low window and was alarmed (seed 30, 91% delivered). The
  other five alarmed fields delivered 48–82%: real loss.
- **The same honest fields, the router's own ledger**, its reports as lossy as
  its data (about 80% arrive). The alarm rose on 4 of the 39 fields, which
  delivered 23–75%, and on none of the 26 that delivered ≥ 90%. With
  the first version's timeout of two periods it rose on 9, and on 3 of the 26,
  one of which delivered 98%. Given the reports that really arrived, the
  reference and the router agree within 0.01 on every first hop. Tracking adds
  the reports to the air, so these are not the same runs packet for packet.

These numbers were measured on 2026-12-23, with the reference starting at 1.0
as §3.4 says (wf-mcj9). The first version of this section had 16 alarmed fields.
Most of the drop to 6 comes from routing changes merged since (#500, #502,
#509, #514): the day before, without them, it was 17.

So the signal does what it should on an attack. On an honest field it reports
the truth, which includes accidental loss. That is useful (§5), and it is one
reason ranking by it is not in this design (§3.6).

### 3.6 Not in this design: ranking by the ratio

Earlier drafts had a Phase 2 that lowered a path's rank by its ratio. It is
out: nothing measures that it helps, §4.2 shows a way it hurts, and its
design would be rewritten around the measurements anyway. Ranking by the
ratio comes back, if at all, as its own proposal. The routing engineer's
review of this doc gives it its starting requirements, kept here so they are
not rediscovered:

- **Scope: `select_path` only.** A factor in `effective_tq` would advertise
  one node's verdict about its own flows to every node downstream, and make
  any stability argument mesh-wide. In `select_path` the re-flooded TQ
  follows the selection, which is what design 29 (#120) requires. It applies
  only on an authenticated mesh (§4.2), and after every selection filter,
  including any feasibility rule design 47 (#295) adds, so it only reorders
  paths that are already admissible.
- **The report-path attractor** (§4.2): one captured relay on the *reverse*
  path drops reports, demotes the honest forward first hop, and draws the
  flow onto itself if it is the next-best first hop; there it reads good.
  Ranking makes that worse than today, where that relay is not on the flow.
  This is the main thing the proposal has to answer.
- **Loss on every first hop is not a first-hop problem.** A rule that stops
  applying the factor when two or more first hops each have `MIN_JUDGED`
  verdicts and all read bad avoids churning the route past a dropper every
  hop leads to. It needs *two* hops, or a source with verdicts only for the
  dropping hop never moves.
- **Engine shape.** The factor lives in a map keyed `(dest, neighbour)` in
  `BatmanEngine`, not on `NeighborStats`. A `NeighborStats` that ages out and
  is relearned, or is evicted from the full four-path table (#230), comes back
  fresh at full rank, so a demoted relay could withhold its OGMs for one ageing
  budget and return clean, again and again. The map, like `proven`, outlives
  the path. It needs a capacity none of the engine's four const generics
  gives: a fifth generic, or a derived size, which changes the engine's public
  type on every board (and meets design 45's series, #304). `set_delivery`
  must call `refresh_selection(dest)`, or reads and forwarding disagree (#117); the
  management read must say whether it reports raw or factored TQ; a
  factor-driven change must not reset Trickle.
- **What its shadow-mode sweep measures** (factor computed, not applied, on
  the reroute and mobility sweeps, reports carried over the reverse route):
  delivery and reroute time with and without the factor, how long a
  report-path dropper on an asymmetric topology holds a flow it was not
  carrying, how often the factor moves a route on accidental loss (§3.5: the
  router alarms on 4 of 39 honest fields), and the still-field loop share (#294).

**Measured since, on captured relays** (`sim/scenarios/delivery_rank_shadow.py`,
seeds 0-19 on two OGM schedules, signed fields). Ranking by TQ times the ratio
costs honest fields about 1.6 points of delivery. Applying the ratio only to a
hop the §5 alarm would name costs them nothing measurable: with the four busiest
relays dropping data, a prototype router delivers 46% instead of 35%. wf-6u6g
carries the numbers. **The proposal is design 71**, which measures the
report-path dropper, relay failure, mobility and loops, and needs neither the
factor nor the map above. It is built (`wf-mg58`).

### 3.7 Who handles which packet type

Every gate that classifies a BATMAN packet type gets an explicit arm for both,
so none falls into a catch-all:

| gate | data: `UnicastTracked` 0x0f, `UnicastTrackedOpen` 0x11 | report: `DeliveryReport` 0x10, `DeliveryReportOpen` 0x12 |
|---|---|---|
| `link_may_tx` (`lib.rs`), `LinkFeatures` | `tx_data` | `tx_data` |
| rx data gate (`lib.rs`, `handle_frame`) | `rx_data` | `rx_data` |
| `inner_offset` (`lib.rs`) | 31 / 23, the header | never reaches it; named, returns `payload.len()` (empty inner frame) |
| `RequiredProof` (`wayfinder-driver-core`) | `Tag` | `Tag` |
| `plan_dispatch` size check (`wayfinder-driver-core`) | refused over the egress link's `max_frame_len`; the seqno is voided (§4.1) | refused likewise; nothing to void |
| `handle_rx` dispatch (`engine.rs`) | `handle_unicast`, beside `Unicast` | `handle_unicast` too: the same relaying, and one body costs a board less flash |
| accepted by `delivery.rs` | 0x0f if its data tag verifies; 0x11 only on a node with no trust anchor | 0x10 if its tag verifies; 0x12 only on a node with no trust anchor |

`track_data` (§3.1) is not a gate: it decides at the source which type a
frame is built as, and a relay forwards all three regardless of it.

- **Data gate for reports.** A report exists only because data flows, so it
  rides the data gate, as next-hop proof does: a link an operator set to carry
  no data stays quiet. The consequence is stated rather than hidden: a flow
  whose *reverse* route crosses a `tx_data`/`rx_data`-off link gets no reports
  and reads as lost. `LinkFeatures` asymmetry is for fronting terminal meshes,
  where an operator who turns tracking on is told by the alarm that the return
  path is closed.
- **Routing a report.** The engine forwards it toward `dest` exactly as it
  forwards tracked data (`handle_unicast`: TTL, next hop, `DeliverLocal` at the
  destination). It needs the routing table and nothing
  else, and the engine already has that arm. At the destination,
  `CentralRouter` hands the `DeliverLocal` to `tracked.rs` in one call, the
  way the four credential arms are one call each.
- **Where `delivery.rs` and `tracked.rs` live.** `libs/wayfinder/CLAUDE.md` puts new
  control-plane exchanges in `auth/` so each builds its own frames. The
  ledgers have to run on an open mesh, where `CentralRouter::auth` is `None`,
  so both sit beside `auth/`. `delivery.rs` holds the ledgers as plain state.
  `tracked.rs` follows the pattern of `auth/`: it builds both headers, and
  makes and checks their tags through `OgmAuth` when there is one. The tag computation itself stays in `auth/end_to_end.rs`.
- **On an open mesh** the epoch is the same boot counter (§3.1), which needs
  no key; data goes as `UnicastTrackedOpen` and reports as
  `DeliveryReportOpen`, neither with a tag, and the destination counts every
  tracked frame without verifying. Nothing is authenticated there anyway (§4.2).

## 4. Correctness and edge cases

### 4.1 Bounded state, bounded traffic

Both ledgers are fixed-capacity with least-recent eviction. An evicted source
row only delays judgement: its pending seqnos are dropped unjudged. An evicted receiver row costs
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
header, CRC, before the driver's own framing), with a 100-byte payload. On an
authenticated mesh, with the 24-byte directed trailer: an untracked data
frame is 133 bytes, a tracked one 155, a report 71 (47 + the trailer). On an
open mesh, with no trailer: 109, 123 and 31.

| mesh | SF | untracked frame | tracked frame | report | added per data frame (1 report per 4) |
|---|---|---|---|---|---|
| authenticated | 7 | 220 ms | 251 ms | 128 ms | 31 + 32 = 63 ms (+29%) |
| authenticated | 9 | 697 ms | 800 ms | 411 ms | 103 + 103 = 206 ms (+30%) |
| authenticated | 12 | 5.1 s | 5.7 s | 3.1 s | 0.66 + 0.78 = 1.4 s (+28%) |
| open | 7 | 185 ms | 205 ms | 72 ms | 20 + 18 = 38 ms (+21%) |
| open | 9 | 595 ms | 656 ms | 247 ms | 61 + 62 = 123 ms (+21%) |
| open | 12 | 4.3 s | 4.8 s | 1.8 s | 0.49 + 0.45 = 0.94 s (+22%) |

(A 4-byte data tag, a 27-byte header, would cost +26%, +27% and +28%: 5 ms
of 251 at SF7, 21 ms of 800 at SF9 and nothing at SF12, where LoRa time on
air moves in whole symbol groups. Below, "Header width", is why it is not
taken.)

About 30% more airtime per data frame on an authenticated mesh and about
21% on an open one, half of it the header and half the reports, at any
spreading factor. **That cost is accepted on a link that
turns tracking on**: it is the price of a data-plane signal an insider cannot
forge, tracking is off by default and chosen per link (§3.1), and an operator
leaves it off on a duty-cycled LoRa link and on for UDP, VPN and Ethernet
links, where the header is about 1.5% of a 1,500-byte frame. Halving the
report share means `PERIOD_GAPS` 8, which doubles detection time at low
rates; §9.5 keeps it at 4.

On a fragmenting medium the cost rises in whole fragments, not smoothly: a
frame that fitted in *n* fragments may now take *n* + 1.

**The payload ceiling per medium.** The 22 bytes (14 on an open mesh) come
out of every medium's reassembly cap. Each cap counts the 14-byte link header
(`[dst][src][protocol]`); on an authenticated mesh a data frame also carries
the 24-byte directed trailer. The largest inner frame (the encapsulated host
frame) a data frame can carry:

| medium | reassembly cap | `Unicast`, authenticated | `UnicastTracked` (authenticated) | `Unicast`, open | `UnicastTrackedOpen` |
|---|---|---|---|---|---|
| BLE (`libs/blue`, `MAX_REASSEMBLED_LEN`) | 270 | 223 | 201 | 247 | 233 |
| 802.15.4 (`libs/ieee802154`) | 512 | 465 | 443 | 489 | 475 |
| raw LoRa (`libs/lora-link`) | 512 | 465 | 443 | 489 | 475 |
| rylr998 (`libs/rylr998`, `frag.rs`) | 512 | 465 | 443 | 489 | 475 |

`270 − 14 − 31 − 24 = 201` and `270 − 14 − 23 = 233`, and likewise for the
others.

**Header width: what each field costs, and what narrowing it would cost.**
Could the authenticated header be shorter still? Each option, against the 31-byte header above (22 over `Unicast`):

| change | bytes saved | what it costs | taken? |
|---|---|---|---|
| data tag 16 → 8 | 8 | none that matters: forging one verified frame costs 2⁶⁴ online guesses | **yes** |
| data tag 8 → 4 | 4 | one verified forgery, an expected 2³² online guesses paid once (about 50 days at 1,000 frames/s over UDP), names a far-ahead epoch or seqno and holds a false "lost" on that `(S, D)` pair until the certificates change (§3.1). Closing that needs a new rule, below | no (§9.6 puts it to Ben) |
| data tag 8 → 0 on an authenticated mesh | 8 | the destination vouches for whatever a relay sends under a real `(orig, seqno)`, so a selective forwarder strips the payload and passes (§8.G) | no |
| `seqno` 32 → 16 bits, epoch advanced on wrap | 2 | see below | no |
| `seqno` 32 → 24 bits, epoch advanced on wrap | 1 | the same machinery as 16 bits; a wrap every 16.7 M frames (19 days at 10 pkt/s, 4.7 h at 1,000) | no |
| `epoch` 32 → 16 bits | 2 | a lifetime of 65,535 boots per identity, after which the node must fail closed and take a new identity; and a provisioned host that loses its counter restarts in `[1, 2¹⁵)`, so an old epoch is reused with probability about `(boots before + after) / 2¹⁵`: about 0.6 for 10,000 boots each, against 10⁻⁵ now (§3.1) | no |

**A 16-bit `seqno` with the epoch advanced on wrap keeps the replay argument,
and is still not worth 2 bytes.** The invariant (§3) needs each `(epoch,
seqno)` used once under `K_SD`, and the epoch ordered. Both hold if, before
any row's `seqno` reaches 2¹⁶, the source advances the router-wide epoch by
the same write-then-use rule as a boot (§3.1) and every row restarts at 0
under it: within one epoch no row wraps, epochs still never repeat, and a
destination still resets on a newer epoch and refuses an older one (§3.3).
What it costs is everything around that:
- **A durable write in mid-run, driven by traffic.** The router is `no_std`
  and does not own the store, so it needs a new request to the shell ("advance
  my epoch"), and frames sent while the write is pending go untracked. At
  1,000 pkt/s to one destination that is a write every 66 s; at 10 pkt/s,
  every 1.8 h.
- **A resync of every flow at each wrap.** The epoch is router-wide, so one
  busy row's wrap moves every row. At each destination, frames of the old
  epoch still in flight arrive after the new one and are refused as older,
  and the source refuses reports for its previous epoch: up to one report
  period of false "lost" on every active flow, on every wrap. Avoiding that
  means judging two epochs at once, which is more state at both ends.
- **Epochs consumed by traffic as well as boots**, which raises the overlap
  probability of a provisioned host's random restart (§3.1) in proportion.
- **No airtime back.** The 2 bytes fall inside a symbol group at every
  spreading factor (155 and 153 bytes take the same 251 ms, 800 ms and
  5.7 s). On rylr998 they are 1.1% of a fragment.

**A 4-byte data tag needs a rule that bounds one verified frame, and the best
one found only multiplies the price.** The attack of §3.1 works because one
verified frame moves a row anywhere: to any newer epoch at once, or to any
seqno ahead. A cap on the jump does not work, because the legitimate jumps
are unbounded too: a provisioned host whose counter was lost restarts
anywhere in `[1, 2³¹)` (§3.1), and a row the source re-created at
`seqno_floor` starts arbitrarily far ahead. The rule that does bound it is
confirmation: a newer epoch, or a seqno more than 64 ahead of `highest`, is
held as a candidate and adopted only after *k* distinct verified frames in
it, with the live row kept and counted meanwhile. A recording of one forgery
then confirms nothing, so the forger must make *k* forgeries in the same
candidate, at *k* × 2³² guesses. That raises the price linearly, not
exponentially (*k* = 4 is still about 200 days at 1,000 frames/s, once), it
adds a second epoch and bitmap to every receiver row (12 bytes, 384 on a
host), and it delays every honest reboot's first *k* frames into the
candidate, where they need their own judging rule at the source. Eight tag
bytes close the same attack with no rule at all, for 5 ms of 251 at SF7, 21
ms of 800 at SF9 and nothing at SF12.

So the header stays at 32-bit `epoch` and `seqno` and an 8-byte data tag:
22 bytes per frame on an authenticated mesh and 14 on an open one.

**A tracked frame over its egress link's cap takes no verdict.** If the
frame were sent and refused by the link's `send`, it would read as lost and
charge the first hop, which never saw it: a false alarm against an honest
neighbour, for a local MTU problem. So
`plan_dispatch` compares the assembled frame with the egress link's declared
`FanOut::max_frame_len`, the check `merged_frame_fits` already makes for a
multicast merge (#233 is the same failure for an OGM). A tracked frame over
it is not sent, and the router marks its seqno **void**: judged, neither
received nor lost, and counted as unsent in the §5 metric, beside the
existing oversize counter. The seqno is still consumed, because it was taken
in `handle_local`, which knows the egress interface but not the link's
frame cap (that is the shell's `FanOut`); a void bit is exactly what the
ledger does with a seqno it never sent. A link that declares no `fan_out`
(UDP, raw L2) declares no cap either, and carries Ethernet-sized frames.
A frame that fits the source's link but not a *later* hop's medium is lost
at that relay, and reads as lost against the first hop. That verdict is
true: data of that size does not arrive along that path, and moving to a
path that carries it is the right response.

`plan_dispatch` voids the seqno in the same way when it holds no key for the next
hop, or when the driver does not have the link. The metric counts all three.

### 4.2 Who can lie

- **An insider relay on an authenticated mesh** cannot make a "received"
  verdict (§3, the invariant). Dropping data or reports reads as lost (§3.4).
  Forwarding a header-only or junk-payload frame under a real `(orig, seqno)`
  fails the data tag, so the destination does not count it and it reads as
  lost. Rewriting `orig`, `epoch` or `seqno` fails the tag likewise.
  Replaying a recorded report changes nothing within a boot and is refused
  across one (§3.3).
- **Replaying a recorded data frame**, by an insider or by any member in
  radio range of the path, cannot move a row the live source holds (§3.3). A
  frame from an earlier boot names an older epoch and is refused. A frame from
  this boot is behind `highest`, because seqnos only increase within an
  epoch: if it is one of the last 64 it sets the bit of a frame that the
  replayer did carry to the destination's path, which it could equally have
  forwarded then; anything older changes nothing. Setting a bit behind
  `highest` does not protect a row from eviction (§3.3).
- **An off-path member** cannot create or move a receiver row under another
  source's `orig` with anything it makes: it fails the tag (§3.1, §3.3). With
  frames it recorded from a source to *this* destination (the data tag binds
  `dest`), it can create a row only while the destination holds none for that
  source, and hold it only by replaying the recording forward, re-creating
  the row after each release (§4.4). If the source is live and its counter is
  intact, its next frame names a newer epoch and takes the row back at once.
  It does not if the source's host lost its counter file and restarted below
  the recording's epoch (§3.1, §4.4). What that buys an attacker is the limit
  in §4.4.
- **An insider on the report path but not the data path.** The forward route
  S→D and the reverse route D→S are chosen independently and are often
  asymmetric. Say S's data goes through honest N and D's reports come back
  through captured M. M drops the reports, S's frames through N time out as
  lost, and the verdict lands on **N**, a hop that did nothing wrong. §3.4's
  rule that "no report" means lost is still right (judging it unknown would
  let a forward-path dropper go unjudged, and D cannot report on a flow it
  never saw), so this is a limit, stated:
  M can raise and hold a false `DataNotDelivered` against N for as long as
  it likes, and the false ratio feeds the ML features (§7.3). §5's alarm
  text does not name N as the culprit for this reason. No route moves, since
  this design ranks nothing. Were the ratio used to rank, M could draw the
  flow onto itself; §3.6 records that as the first thing a ranking proposal
  must answer.
- **An insider, when tracking is per link** (§3.1). On a link with
  `track_data` off it drops data freely and nothing sees it: that is the
  operator's choice not to watch that link, the same as tracking off
  everywhere. It cannot drop part of a watched slot and keep the ratio up,
  because every frame a source sends through a first hop on a tracked
  interface is tracked. What it gains over mesh-wide tracking is **moving a
  watched flow onto an unwatched link**. `track_data` is read only at the
  source's first-hop interface, and the frame's type then holds end to end,
  so the insider need not neighbour the source. **Any insider M that can
  attract S's route to D through any first hop of S on an untracked
  interface** has this escape: M, anywhere downstream of that first hop,
  inflates the TQ it advertises toward D, S picks the untracked first hop
  over its tracked one, and M drops the data unwatched. An insider that does
  neighbour S on the untracked link has a second way in, starving the
  tracked link's keep-alives so `interface_to_neighbor` moves. Winning the
  route is an attraction BATMAN already allows an insider; per-link scope
  adds that the flow then escapes detection. The
  §5 metric counts, per destination, the frames sent untracked as well as
  tracked, so a flow that leaves its tracked links is visible to the
  operator, but no alarm fires, because an honest failover from UDP to a
  LoRa backup looks the same. This is the cost of per-link scope, and §9.6
  puts it to Ben.
- **An insider at the destination** controls the destination's own traffic
  anyway. It can claim it received nothing, which costs that source only its
  route *to that destination*. A verdict is per `(dest, first hop)`, never
  per neighbour.
- **On an open mesh** anyone can forge a frame or a report, so a ratio there
  can be made to say anything. It feeds metrics, the alarm and the ML
  features only, and an operator reads it as unauthenticated.

### 4.3 Loops and oscillation

None, by construction: this design changes no route, no TQ and nothing a node
advertises. A loop (#286) loses data, which the signal sees as loss on the
first hop that sends into it. It does not see the loop itself.

### 4.4 Limits

- **Detection, not avoidance.** Every dropper this design detects keeps the
  route it had: the source learns, the operator is alarmed, and the ML
  features carry it. A dropper past the first hop is also not *located*:
  doing that needs source routing or per-hop reports, which is out of scope.
- **A grayhole under the threshold** stays under the alarm. Its ratio still
  reads its true delivery share, which is what the ML feature wants.
- **Low-rate flows** judge slowly, in proportion to their rate (§3.4), and
  never wrongly: the timeout is timed from a group's last frame and scales
  with the gap.
- **High-rate flows over a slow return path** are judged lost past
  `rate × trip ≈ 48` (§3.4, rule 3).
- **More than 50% loss** stretches the destination's inter-arrival gap past
  twice the source's inter-send gap, so some frames that did arrive time out
  before their report. The ratio then reads low. Such a path is under the
  alarm threshold anyway.
- **Receiver capacity, and rows held by replay.** A destination counts at
  most `MAX_REPORTING_SOURCES` sources (32 on a host; boards are never
  destinations, §3.1). A row whose `highest` advanced within its last report
  period cannot be evicted (§3.3), so a source that starts sending once every
  row is protected is not counted, and reads as lost on every first hop it
  tries. A live source's own row is always protected, so this only ever
  affects a source that is *starting* a flow to that destination, or resuming
  one after its row was released (120 s quiet).
  - **Honestly**, it takes 32 sources sending to one host at once. The
    operator sees the destination's occupancy at 100% and its "no free row"
    counter rising (§5).
  - **By replay**, a member needs, for each of the 32 rows, a recording of
    tracked frames *to this destination* from a source that is not now
    sending to it, and must keep replaying each recording forward: one frame
    per report period holds the row. When the recording runs out the row is
    released 120 s after its last advance (§3.3), the destination then holds
    no row for that source, and frame 1 of the same recording creates it
    again. No rule stops that: the row was released, so nothing remembers
    the recording's epoch. A recording of *n* ≥ 2 frames therefore keeps a
    row protected for about *n* of every *n* + 1 periods, **with no end**,
    for as long as the member keeps replaying. Only a frame from the live
    source, which names a newer epoch, takes the row back (§3.3). So the
    32-row residual below is sustained, not time-limited.
  - **What it buys.** If the victim's flow to the destination starts while
    all 32 rows are held, the victim's frames are not counted, so every first
    hop it uses reads lost: a false `DataNotDelivered` against honest hops,
    sustained while the replays go on. The destination's "no free row"
    counter shows the refused source, which is how an operator tells this
    from real loss. A selective forwarder on the victim's path is still
    flagged, since its verdict is "lost" either way.
  - So the expected red-team verdict for S.4 (selective forwarding by a
    captured relay), **run with `track_data` on every interface**, is
    **PARTIAL**: always detected, never avoided by this design, and the alarm
    can be made noisy on a destination whose 32 rows a replaying member
    holds. With any interface untracked, the verdict for an insider that
    attracts the route through an untracked first hop is **GAP** (§4.2): it
    drops unwatched, and only the §5 tracked/untracked split shows the move. A smaller `MAX_REPORTING_SOURCES` lowers that bar
    proportionally, which is one reason a host's profile keeps 32. The
    verdict is the security engineer's to give (§7.4). **Given (wf-l9q7):** `GAP`
    in both configurations, because the battery has no `PARTIAL` and the data is
    lost either way. With tracking on, the alarm names the relay after 8.0 s
    (design 09 §8.15).

- **No key for the other end.** Both tags need `K_SD`, which the key cache
  holds only while it has room for the other endpoint's certificate
  (`MAX_NEIGHBOR_KEYS`). Without it the destination cannot verify or report,
  and the source judges on timeout: the route reads as lossy. That fails
  safe, but noisily on a node whose cache is smaller than the set of nodes it
  talks to, so the metric counts untaggable frames and reports separately.
- **No durable counter, or a lost one.** A shell with no store, whose write
  fails, or whose record is unreadable sets no epoch,
  and that node's own data is untracked (§3.1); the last two also raise
  `DeliveryEpochLost`. A shell that passed a value it had not durably written
  would reuse epochs across reboots, and with them replayable frames and
  reports, so the rule is write-then-use. A host whose operator-provisioned
  identity outlives a deleted counter file restarts at a random value: an
  epoch is reused with probability about `boots / 2³¹`. Otherwise, with no
  attacker, the cost is at most 120 s of uncounted frames per destination
  still holding a newer epoch (§3.1, §3.3). **Under replay it is not
  bounded:** in the half of cases where the new start lands below the old
  run's epochs, any member holding the old run's recorded frames to a
  destination holds that destination's row at the old epoch, by the replay
  bound above, and the live source's frames to it are refused as older for as
  long as the member keeps replaying (§3.1). The source raises
  `DataNotDelivered` on its honest first hops. §9.3 records this as a cost of
  option A on a provisioned host.

- **Seqno exhaustion**: 2³² frames per boot per source (§3.1). The source
  stops tracking until it reboots, and the metric says so.

### 4.5 Tests the implementation starts from

Each is a failing test before its code, per the `tdd` skill:

1. All four types round-trip through `wire.rs`, with `ttl` at byte 2 of each,
   as in `Unicast`. A relay forwards a tracked frame of either data type with
   everything but `ttl` unchanged and `ttl` decremented. A truncated
   `UnicastTracked` (under 31 bytes), `UnicastTrackedOpen` (under 23),
   `DeliveryReport` (under 47) and `DeliveryReportOpen` (under 31) are
   dropped through `handle_rx` with no panic, and `libs/batman/fuzz` reaches
   all four: every relay, every board included,
   parses them from the air.
1b. **An old node**: given a frame whose type byte it does not know, the engine
   drops it, neither relayed nor delivered to the host. `wf-x7un` made that the
   behaviour and pinned it (`test_unknown_batman_packet_type`,
   `an_unknown_sub_type_is_never_forwarded` and
   `an_unknown_sub_type_is_never_delivered_to_the_host`), so this design adds
   no test of its own. A node built before `wf-x7un` behaves as §9.1 describes.
2. With tracking on, `handle_local` emits only `UnicastTracked` on a node
   with a trust anchor and only `UnicastTrackedOpen` on one without, with the
   router's `boot_epoch` and consecutive seqnos per destination. In PR A,
   which has no `track_data` bit yet, "on" means "an epoch has
   been set": the test calls `set_boot_epoch`. A is inert in a real node
   because no shell calls the setter until C, not because the router cannot
   track. B adds the setting and runs this test with it on and off. A row
   re-created after eviction starts at `seqno_floor`, above every seqno its
   predecessor used. With no epoch set, it emits plain `Unicast`. A second
   `set_boot_epoch` is refused and leaves the first epoch in place.
2c. **Per link** (B): with `track_data` on interface 0 and off on interface
   1, and a destination reachable through a first hop on each, a frame
   whose next hop egresses on 0 goes out tracked and takes a seqno, and one
   whose next hop egresses on 1 goes out as plain `Unicast`, takes no seqno
   and leaves the source ledger untouched; the metric counts it as sent
   untracked. Each frame `handle_local` builds on a node with an epoch set
   comes back with the interface it was decided on, and `plan_dispatch`
   sends it there (`Egress::Iface`), never through a second lookup: with
   the keep-alive miss of `handle_local_switches_to_live_alternate_after_keepalive_miss`
   falling between `handle_local` and dispatch, a tracked frame still leaves
   on the tracked interface and an untracked one on the untracked interface.
   A frame whose pinned interface refuses data (`tx_data` off) is refused
   by `handle_local` with `LocalSendError::TxGated` before any seqno is
   taken, tracked or not: the source ledger is untouched and nothing reaches
   `plan_dispatch`. A per-link OGM sent as `Egress::Iface` is still not
   re-gated in `plan_dispatch` (the existing contract). With no link evidence, the `ident_table`
   interface decides; with no interface at all, the frame is plain `Unicast`
   with no seqno. Turning `track_data` on at runtime starts tracking the next
   frame under the boot's epoch, with no restart.
   `SetConfig` refuses to turn it on for a node with no boot epoch, which would
   otherwise accept the setting and measure nothing.
2b. A tracked frame whose assembled length exceeds the egress link's
   `FanOut::max_frame_len` is not sent, and its seqno is void: it is never
   judged lost, no ratio moves, and the `oversize` counter rises. One that
   fits is sent.
3. The receiver ledger reports after 16 counted frames, or after the report
   period, and never with nothing new. The period follows the inter-arrival
   gap within 2–120 s. Its bitmap matches the seqnos counted. A frame of a
   newer epoch resets the row at once. A row whose `highest` has not advanced
   for 120 s is released, and the source's next frame (of any epoch,
   including an older one after a lost host counter) creates a fresh row.
4. The source ledger judges each seqno once. A group uncovered `timeout` after
   its *last* send is judged lost, and no earlier. **Low rate:** a lossless
   stream at 1 pkt/s and at one frame per 20 s is judged entirely received.
   A seqno leaving the ring unjudged is lost. A replayed old report changes
   nothing. A report ahead of `next_seqno` is refused and counted. **A report
   from a previous boot's epoch is refused and counted.** A report recorded
   for an earlier row to the same destination changes nothing in the new
   row.
5. A report whose tag does not verify under `K_SD` is refused (authenticated
   mesh). One tagged for a different `(orig, dest)` pair, or the reverse
   direction, is refused too.
5b. A tracked frame whose data tag does not verify (header-only, junk
   payload, rewritten `seqno` or `epoch`), and, on a node with a trust
   anchor, a 0x0f rewritten to 0x11 with its tag stripped or a 0x10
   rewritten to 0x12, are delivered (data) or dropped (reports) as today and
   not counted: no row, no bit, `highest` unmoved, and the source judges it lost.
   **Replayed verified frames:** one from an older epoch is refused and
   counted and leaves the row as it was; one from this epoch never advances
   `highest`, sets at most its own bit if it is within the 64, and changes
   nothing if it is older. **A frame naming a newer epoch, or a seqno far
   ahead, that the live source never sent:** one with a guessed 8-byte tag
   fails, is counted as a bad tag and moves nothing. (A verified one cannot
   be made without `K_SD`; §3.1 is why the tag is 8 bytes and not 4.)
5c. Pinned vectors for both tags, with `K_SD` = bytes `00 01 … 1f`, source
   `orig` = `02:00:00:00:00:01`, destination `02:00:00:00:00:02`,
   `BATMAN_VERSION` 6, epoch 7, seqno (or `highest`) 42, so the counter is
   `(7 << 32) | 42`:
   - data tag, context `"wf-dt" ‖ 06 ‖ 020000000001 ‖ 020000000002`, payload
     `"wayfinder"` (9 ASCII bytes): full `frame_tag`
     `6c0a70f6c78fd6d731fa33946d9e0a69`, carried tag `6c0a70f6c78fd6d7`;
   - report tag (sent by the destination, so its `orig` is
     `02:00:00:00:00:02`), context `"wf-dr" ‖ 06 ‖ 020000000002 ‖
     020000000001`, bitmap `0x8000000000000001` big-endian:
     `a2a741b82c9568e3e0e52a25288e070e`.

   Both were computed with `wayfinder_auth::frame_tag` at `6dc5285` and
   cross-checked against an independent keyed-prefix BLAKE2s in Python. The
   truncated comparison accepts the carried 8 bytes, refuses any one of them
   flipped, and is `ConstantTimeEq` on `[u8; 8]` (§3.1).
5d. **A trust-anchor change** (`SetAuth` installing, replacing or removing an
   anchor) empties the source and receiver ledgers in the same call. A
   receiver row built from a 0x11 with a forged far-ahead `highest` while
   open is gone once the anchor is installed, and the first authenticated
   report is applied. The source's next row to any destination starts at or
   above `seqno_floor`, which is above every seqno used before the change;
   `boot_epoch` is unchanged. Removing and reinstalling the same anchor in
   one boot reuses no `(epoch, seqno)`.
6. The ratio decays toward unknown with the half-life when nothing is judged.
7. A three-node line (in `wayfinder-driver-core`'s tests, since the
   `wayfinder-test` harness runs the default profile, which has no rows) with
   the relay dropping only `UnicastTracked` (a test-only egress filter): the
   source's ratio for that
   first hop falls below 0.5 within `timeout` + 2 windows, and the alarm is
   raised.
8. In the same line, the source's route and its re-flooded OGM TQ toward
   `dest` are identical with tracking on and off: the signal moves nothing.
9. The capacity tests (`capacity_tests.rs`) cover both ledgers at capacity,
   with least-recently-advanced eviction, and a profile that omits the two
   fields (0 rows) builds and relays all four types. **Frames with a
   spoofed `orig` that fail the data tag never create a receiver row or evict
   a verified one. A row whose `highest` advanced within its report period is
   never evicted. A row fed only by verified replays behind `highest` is
   evictable one period after its last advance. A row that has not advanced
   for 120 s is released.**
10. The host's boot counter (`wayfinder-tap`, over `FileStore`): each start
   with a record bound to this identity uses a value strictly above the last,
   and only after it is written; a write that fails sets no epoch and raises
   `DeliveryEpochLost`. An unreadable record does the same and is left
   untouched. A record bound to another key gives a value above it. No record with a freshly generated identity starts at 1; no record
   with a provisioned identity starts in `[1, 2³¹)` from the injected RNG.
   The counter advances at every boot whether or not any link has
   `track_data` on.


`sim/tests/test_delivery.py` already pins the timing rules of 3, 4 and 6
against the sim reference, and the parity test of §7.1 holds the Rust to the
same verdicts.

## 5. Observability

- **`AlarmKind::DataNotDelivered`**, `Subject::Node` (the first hop), raised
  when a slot's ratio first falls below 0.5 with at least 16 judged seqnos,
  and cleared when it rises back above 0.7. It is raised again after each
  further window that leaves the ratio below 0.5, because the board shows
  a condition nobody repeats as past. One row stands for the first hop, so
  it clears only when no destination through that hop is failing. It clears
  too when this node can no longer measure the loss: the traffic stops and the
  ratio fades (§3.4), the row or its slot makes way for another, or the ledger
  is emptied (a new trust anchor, or revocation). Its meaning, and its text, is
  "data to D sent via N, **or the reports back**, did not arrive". It does
  not name N as the culprit: the dropper may be past N, or on the reverse
  path and not on N's side at all (§4.2), or a relay that predates 0x0f
  (§9.1). On an honest field this alarm is true: it is accidental loss
  (§3.5), and an operator wants it.
  #160 covers the dashboards' naming of new kinds.
- **`AlarmKind::DeliveryEpochLost`**, `Subject::Node` (this node), raised at
  startup when the boot-counter record is unreadable or cannot be written
  (§3.1). It stays up for the boot: the node is not tracking its own traffic,
  and the fix (deleting a damaged record, or a disk that can be written) is the
  operator's.
- A management read (`add-metric`): per tracked destination, per first hop,
  the ratio, the judged count, the age of the last verdict, and the frames sent
  and delivered; and per source this node receives from, its epoch and the
  frames received (§3.2, "Running totals"). Also the two
  ledgers' occupancy as `TableOccupancy`, saturating counters of refused
  reports (bad tag, wrong epoch, ahead of `next_seqno`, no row), of
  uncounted tracked frames (bad tag, no key, older epoch, no free row), of
  tracked frames voided unsent (§4.1), and of rows released idle; per
  destination, the frames sent tracked and the frames sent untracked because
  their egress link has `track_data` off (§4.2: how a flow that left its
  tracked links shows); and
  whether this node is tracking its own traffic at all (`boot_epoch` present,
  seqnos not exhausted).
  This is `GetDeliveryStatus`, read by `wayfinderctl delivery`, the TUI's and
  the web dashboard's Metrics tabs, and the Prometheus exporter. It gives the node's own boot epoch
  rather than a yes or no, so that a reader can pair the counts of both ends of
  a flow.
- `trace!` on each report sent or received (metadata only, per the logging
  rules). `debug!` on each alarm transition.

## 6. Relation to other designs

- **Design 36** (per-hop proof with delivery counts) is for an *outsider*
  wormhole, and it costs 8 bytes per proof round. This design is for an
  *insider* anywhere on the path, and it costs 22 bytes per data frame (14 on
  an open mesh) plus reports, on the links that turn it on (§4.1). They do not compete, and design 36 §7 already says so.
- **Design 41** (rank by OGM reception ratio) measures the first hop's
  *control* plane for every destination, with no traffic needed. This design
  measures the *data* that flows, end to end. Design 41 fixes most of the
  accidental loss in §3.5 before any data is sent. This design catches what
  design 41 cannot see by construction: loss that is selective, or beyond the
  first hop. Design 41 acts on it, in the TQ itself; this design only
  reports it (§3.6).
- **Design 27** (link-layer encryption) hides packet types from an outsider,
  not from an insider, who decrypts per hop. Nothing here changes.
- **`auth/pairwise.rs`'s reboot replay** needs the same per-boot value as
  §3.1's epoch. This design adds the boot counter for its own use only; using
  it there is a separate change.

## 7. The ml lane's half

None of this needs a Rust change from the ml lane (1 and 2 are built, wf-mcj9):

1. **Sim reference (shipped with this doc).** `wayfinder_sim.delivery`
   computes the §3.2–§3.4 ledger from `Flow` traces, and
   `scenarios/delivery_reports.py` gives §3.5's numbers. `sim/tests/test_delivery_parity.py`
   runs it and the router's own ledger on the same seeds: every frame judged by
   both, and the ratios within 0.05.
2. **Binding (PR E of §9.4, out of lane, a few lines).** `PyDriver.delivery_ratios()
   -> list[(dest, neighbour, ratio, judged)]`, with `ratio` 0..1, or `None`
   before the first window. A simulated node tracks with
   `Node(track_data=True)`.
3. **Features (`ml/src/.../schema.py`, schema v6; built).** Two per-candidate columns,
   `delivery` (ratio, 1.0 if unknown) and `delivery_judged`
   (log-scaled count). The oracle already labels around an insider
   (`oracle.withhold`), so roadmap 2.2's retrain needs no label change.
4. **Attack primitives and scenarios.** The ml lane adds to `insider.py`: an
   insider that forwards a tracked frame's header with its payload stripped
   or replaced, and one that records the tracked frames and reports it relays
   and replays them later: within the boot, across a source reboot, and
   forward into a destination that holds no row for that source, re-creating
   it after each release (§4.4); and a **report-path dropper** that drops only
   `DeliveryReport` (§4.2), run on an asymmetric topology where the reverse
   route crosses it, which measures how often it raises a false alarm against
   an honest forward hop. The security engineer then adds three red-team
   cases on those primitives, **header-only/junk forwarding**, **frame and
   report replay** and **report-path dropper**, and re-judges the
   selective-forwarding case (roadmap S.4), **with `track_data` on every
   interface**. For a design that detects and does not avoid, the
   verdict there is `GAP` (this doc first expected PARTIAL, which the battery
   does not have, §4.4): the forwarder is always flagged and keeps its
   route, and the alarm can be made noisy by §4.4's replay-held rows and
   §4.2's report-path dropper. With any interface untracked, an insider that
   attracts the route through an untracked first hop is a GAP (§4.2), and
   the case says which configuration it ran. **Built (wf-l9q7)**, with the
   verdicts in design 09 §8.16: junk and replays do not hide a dropper
   (`HELD`), and the report-path dropper and the replay-held rows have an
   honest hop blamed without moving its route (`BY DESIGN`).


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
  this is why §3.1 tracks per link and never per flow.
- **E. Carry counts in the destination's OGM.** OGMs are flooded, so every
  node would pay for every pair's counts, and OGMs are signed by the
  originator but cannot be paced by data. Rejected for cost.
- **F. Per-neighbour ratio instead of per `(dest, first hop)`.** Simpler
  state, but one dishonest destination (§4.2) or one lossy far branch would
  then mark a neighbour bad for every route through it. Rejected.
- **G. Count frames by header alone, without a data tag, on an authenticated
  mesh.** 8 bytes cheaper per frame, and 16 per report. Rejected: the destination would vouch for whatever a relay sends
  under a real `(orig, seqno)`, so a selective forwarder strips the payload and
  passes (§4.2).
- **H. Persist `next_seqno` instead of an epoch.** A flash write per frame or
  per batch, on boards that must survive an unclean power cut, the same
  objection `auth/pairwise.rs` records. Rejected for one counter write per
  boot (§3.1).
- **I. A random per-boot epoch, adopted after a quiet spell** (this doc's
  second draft). No flash needed, but the destination cannot tell a new
  random epoch from an old one replayed. Any member that recorded an earlier
  boot's frames waits for a pause and replays one, the destination adopts the
  old epoch, and the source's live frames go uncounted for as long as the
  member keeps replaying. Rejected.
- **J. A random epoch confirmed by a challenge.** The destination puts a
  fresh challenge in a report for each new epoch, and adopts the epoch once
  the source's frames come back bound to it. That restores freshness, but the
  destination has to hold and challenge every candidate epoch, an attacker
  holding recordings from more old epochs than the destination has candidate
  slots wins the race for them, and it costs a round trip after every reboot.
  Rejected for the counter, which needs neither.
- **K. Start a provisioned host's lost counter at the wall clock**
  (`max(record + 1, unix_seconds)`, or `unix_seconds` with no record and a
  provisioned identity, falling back to random when the clock is earlier than
  the build time). It would put a restarted epoch above every old one in the
  normal case, closing §3.1's "restarted below" limit. Rejected: a mesh host is
  not reliably time-synced at boot (#288 was exactly this on the hil rig), and
  the fallback test catches only a clock *before* the build, not one that is
  plausible but behind the last run's. A clock that is behind silently gives
  the case it was meant to remove, and one that is ahead and later corrected
  burns epochs, so the guarantee would rest on a time source the design does
  not control. The limit is stated instead (§3.1, §4.4, §9.3). If the host
  shells later gain a trustworthy boot-time clock, this is the cheap fix.
- **L. Rank paths by the ratio in this design (the earlier Phase 2).**
  Rejected for now and recorded in §3.6: no measurement shows it helps, and
  one captured relay on the reverse path can use it to draw a flow onto
  itself.
- **M. Use the hop-by-hop directed trailer as the end-to-end tag.** It
  already rides every directed frame (24 bytes), so tracking would add only
  `orig`, `epoch` and `seqno`. Rejected: it is made per hop under the two
  neighbours' key, so a captured relay re-signs it legitimately after
  stripping the payload. Merging the two is not part of this design.
- **N. A narrower `seqno` or `epoch`.** Rejected with numbers in §4.1
  ("Header width"): 2 bytes each, for a mid-run durable write and a resync
  of every flow at each wrap (`seqno`), or a 65,535-boot lifetime and a
  likely epoch reuse after a lost counter (about 0.6 at 10,000 boots each) (`epoch`).
- **O. One mesh-wide setting instead of per link** (the previous draft).
  It closed §4.2's "move a watched flow onto an unwatched link", but it made
  an operator choose between paying the header on LoRa and watching nothing.
  Rejected in favour of per link (§3.1, §9.6).
- **P. A 4-byte data tag** (the previous draft). 4 bytes cheaper per frame.
  Rejected: one verified forgery, about 2³² online guesses paid once, names a
  far-ahead epoch or seqno and, replayed, holds a false "lost" on one `(S, D)`
  pair until the certificates change (§3.1). The confirmation rule that would
  bound it only multiplies the price (§4.1); §9.6 keeps it as Ben's call.

## 9. Decisions for Ben

**Decided (Ben, 2026-12-22):** every recommendation below.

1. **Wire compatibility.** Four new packet types, 0x0f and 0x10 on an
   authenticated mesh and 0x11 and 0x12 on an open one. **What a node
   built before them does** (before `wf-x7un`; test 1b pins what one does now): `BatmanPacketType::from_u8`
   returns `None`, so `handle_rx` routes the frame by its *link* destination
   (`route_by_dest`). On a relayed hop that address is the old relay itself,
   so it returns `DeliverLocal`, and `inner_offset`'s catch-all gives offset
   0. An old **host** relay therefore writes the whole frame, header and all,
   into its own TAP as an Ethernet frame, and byte 0, the type, becomes the
   first byte of the destination MAC. The two data types (0x0f, 0x11) are
   odd, so the group bit is set and the host sees junk multicast. The two
   report types (0x10, 0x12) are even, so they arrive as junk *unicast* to a
   MAC that is not the host's, which its stack discards unless the TAP is
   promiscuous (a bridge, for instance, floods it on). An old **board** relay
   has no local egress and drops it. Either way the tracked data and the reports
   are lost across that relay, and an old host also receives junk frames.
   **Recommendation:** no `BATMAN_VERSION` bump, upgrade in lockstep, and keep
   the setting off by default, as design 36 §9.1 recommends for its own
   change. Boards are reflashed by hand and so are the last to upgrade, so
   before turning tracking on, the operator checks every node's build over
   the management API. A version bump is the alternative and drops *all*
   frames between mixed nodes, which is worse during an upgrade than losing
   tracked data across one old relay. (Since `wf-x7un` a node drops a type it
   does not know instead. One built before it can also relay such a frame it
   merely overhears, with no hop limit, so on an open shared radio an old node
   makes these new types a storm rather than a loss.) The per-data-frame cost, on a link
   that tracks, is 22 bytes on an authenticated mesh and 14 on an open one
   (12.4% and 7.9% of a 178-byte rylr998 fragment, and the same off every
   medium's payload ceiling), and about 30% (authenticated) or 21% (open) more
   airtime on LoRa with reports (§4.1, which also gives what a narrower header would cost).
2. **Scope: detection only.** **Recommendation:** accept the signal, the
   alarm, the metric and the ML feature (Phase 1 of earlier drafts). Ranking
   by the ratio is not accepted by this doc; it comes back as its own
   proposal, with shadow-mode numbers, and §3.6 lists what that proposal must
   measure and answer. Detection on its own is worth having: today nothing in
   the router sees a selective forwarder (§1), and it is the data-plane
   feature roadmap 2.2's retrain asks for.
3. **A persisted boot counter, or a random per-boot epoch.** The counter is
   what lets a destination order a source's epochs and refuse a replay from
   an earlier boot (§3.1). Since no board originates data (§3.1), it costs: a
   36-byte file per host (`wayfinder-tap`, the identity's public key and a
   `u32`), the `set_boot_epoch` call in the shells that track
   (`wayfinder-tap`, and the tick driver and `wayfinder-py` passing the
   caller's value through), and one alarm kind. No flash region, no
   `wayfinder-storage` primitive and no board change.
   - **A. The counter (recommended).** A recording from an earlier boot
     cannot take a destination's row while the source is live.
   - **B. A random per-boot epoch, no counter.** Nothing persisted. The
     destination cannot order random epochs, so it needs §8.I's "adopt a
     different epoch after a quiet spell" rule, and any member holding a
     recording of an earlier boot can take the row after a pause. The
     victim's frames then go uncounted, and its honest first hops raise
     `DataNotDelivered`.

   **The case for A, with ranking out, is two things, both in this design's
   own scope.** First, the alarm: under B any member holding a recording can
   raise a false, sustained `DataNotDelivered` against honest neighbours
   after every reboot of every node, and an alarm that can be forged that
   cheaply is one operators learn to ignore, which costs the real detection
   §3.5 measures. Second, the ML input: the ratio is a feature of roadmap
   2.2's learned next-hop model (§7.3), so once that model ranks, a forgeable
   "lost" is routing input there. B also means adding the counter later and
   replacing the receiver's epoch rule then. A wins.

   **A's own cost, on a provisioned host.** A host whose identity was
   provisioned by an operator, and whose counter file is then lost while the
   identity survives, cannot tell that from a first boot, and restarts at a
   random value (§3.1); failing closed there would fail every new
   deployment. About half the time the restart lands below the old run's
   epochs, and then any member holding the old run's recorded frames to a
   destination can keep that destination refusing the live source as
   "older", sustained, with no alarm: the same forgeable false "lost" as B,
   but only after a lost file on such a host, not after every reboot. The
   operator's way out is a new identity. A wall-clock start would close most
   of it and is rejected (§8.K: a host is not reliably time-synced at boot).

4. **Who builds what, and which PRs leave their author's lane.** The lanes
   are the ones `scripts/agents/` gives. `libs/batman`, `libs/interfaces` and
   `libs/wayfinder` outside `auth/` are routing's; `libs/wayfinder/src/auth/`
   is security's; `libs/wayfinder-embedded-driver`, `libs/wayfinder-nrf` and
   the board binaries are firmware's; `sim/` and `ml/` are ml's. **No agent
   lane holds** `wayfinder-driver-core`, the driver shells
   (`wayfinder-driver`, `wayfinder-tick-driver`), `bins/wayfinder-tap`,
   `libs/wayfinder-alarm`, the management API (protos, server, client, TUI),
   `libs/wayfinder-py` or `libs/wayfinder-shark`. A PR carrying any of those
   leaves its author's lane and waits for Ben, and a protos change waits for
   Ben whoever writes it.

   **No part of the Rust lands without Ben.** Even the smallest useful cut,
   the wire types, cannot land in the routing lane alone, for two reasons in
   the code on `main` at `3faa5b9`:
   - `required_proof` in `libs/wayfinder-driver-core/src/lib.rs` matches
     every `BatmanPacketType` variant with no wildcard. Adding the four types
     stops driver-core compiling until each has a `RequiredProof::Tag` arm.
     The other uses outside the routing lane (`wayfinder-tick-driver`,
     `wayfinder-server`, `wayfinder-bench`, `wayfinder-driver`,
     `wayfinder-embedded-driver`) only construct or log a type, and need no
     edit for A. B does edit two of them, `wayfinder-driver` and
     `wayfinder-tick-driver`, for the egress pinning (§3.1); that is a
     dispatch change, so it is in B's row and not here. No shell matches
     `LocalSendError` exhaustively on `main`, so the new `TxGated` variant
     needs no arm outside `libs/wayfinder`.
   - Twelve impls spell out all eleven of `CentralRouter`'s const generics
     (§3.2): `wayfinder-driver/src/driver.rs` (4), `wayfinder-server`'s
     `adapter.rs` (4) and `router_handle.rs` (3), and
     `wayfinder-embedded-driver/src/lib.rs:757` (1). Each takes the two new
     ones as parameters. No sound way gives a host 16 and 32 rows and a
     board 0 without them (§3.2).

   Both are mechanical, and both are the small out-of-lane edits a task
   strictly needs, so they go in A. That makes A leave the routing lane
   (driver-core, `wayfinder-driver` and `wayfinder-server` have no owner;
   `wayfinder-embedded-driver` is firmware's), so A waits for Ben, with a
   firmware peer review.

   | PR | files | builder | lane |
   |---|---|---|---|
   | **A.** wire, ledgers, gates | `libs/batman` (wire types, `handle_unicast` and `handle_rx` arms, fuzz), `libs/interfaces` (the two optional profile fields, default 0), `libs/wayfinder` (`delivery.rs`, `link_may_tx`, rx gate, `inner_offset`, `set_boot_epoch`, the host profile's rows, the metric accessor); **out of lane:** `libs/wayfinder-driver-core` (the two `RequiredProof::Tag` arms), the two extra const generics at the twelve impls in `wayfinder-driver`, `wayfinder-server` and `wayfinder-embedded-driver`; tests 1, 1b, 2, 3, 4, 6, 9 | routing | **leaves lane** (driver-core, driver, server; embedded-driver is firmware's): waits for Ben, firmware peer review |
   | **T.** tags | `libs/wayfinder/src/auth/end_to_end.rs`, tests 5, 5b, 5c | security | in lane |
   | **B.** turning it on | `libs/wayfinder-driver-core` (the `plan_dispatch` size check), `libs/wayfinder-alarm` (`DataNotDelivered`), and in `libs/wayfinder` the per-link `track_data` bit in `LinkFeatures` (startup config), the alarm detectors, and the **egress pinning**: `handle_local` returns the interface it resolved and refuses a gated one (`LocalSendError::TxGated`), with `RouterWrites::handle_local` (`router_ops.rs`) following; **out of lane:** the two shells that call it, `wayfinder-driver/src/driver.rs` and `wayfinder-tick-driver/src/lib.rs`, dispatch a pinned frame as `Egress::Iface(i)`; tests 2b, 2c, 7, 8 | routing | **leaves lane** (driver-core, alarm, driver, tick-driver; the shells' dispatch is a behaviour change): waits for Ben |
   | **C.** host counter | `bins/wayfinder-tap` (the counter file over `FileStore`, `set_boot_epoch`), the `DeliveryEpochLost` alarm it raises, test 10 | routing | **leaves lane**: waits for Ben |
   | **D.** management read and runtime toggle | protos, `wayfinder-server`, `wayfinder-client`, the TUI (the `add-metric` path, and `track_data` in `LinkFeaturesData` for `SetConfig`) | filed by routing; builder Ben's call | **out of every lane**, and protos: waits for Ben |
   | **E.** sim plumbing | `wayfinder-tick-driver` (pass the epoch), `wayfinder-py` (`delivery_ratios()`), `wayfinder-shark` (dissect the four types) | ml | **leaves lane**: waits for Ben |
   | **F.** features, primitives | `sim/`, `ml/` (§7.3, §7.4) | ml | in lane |
   | **G.** red-team cases | `sim/scenarios/red_team.py` (§7.4) | security | in lane |

   **Order and what can land alone.** A and T are independent of each other
   and can land in either order. **A lands without B–E** and is inert in a
   real node: it adds no setting and no shell calls `set_boot_epoch`, so
   nothing outside its tests emits 0x0f. Its out-of-lane edits change no
   behaviour: the `Tag` arms are what an unknown type already gets today
   (`None => RequiredProof::Tag`), and the generics only pass capacities
   through. An A-built relay already forwards all four types, which shortens the
   lockstep upgrade of §9.1. **B cannot land before A and T**: it is the PR
   that makes tracking reachable, and on an authenticated mesh without T
   every tracked frame would read as lost. Test 7 asserts the alarm, which
   B adds, so it sits in B. The pinning sits in B, not A, for the same
reason: it changes `handle_local`'s return shape and the dispatch of two
shells nobody owns, which is behaviour, and only a node that tracks needs it.
Keeping it out of A is what keeps A's out-of-lane edits behaviour-free. C, D and E each need only A (E passes the sim's
   own epoch through the tick driver and does not use C's file). F needs E;
   G needs F.

   **Firmware's part.** No board file changes: the profile fields are
   optional, and a board never calls `set_boot_epoch`. One
   `wayfinder-embedded-driver` file does change, in A: the `run_with_mgmt`
   impl at `src/lib.rs:757` takes the two new const generics and passes them
   through, with no behaviour change. What A also changes on a board is its
   linked code: the relay arms, plus whatever the const-capacity branches
   fail to fold away (§3.1). So A quotes `.text + .rodata` at `--release`
   before and after for `wayfinder-wl55jc` and `wayfinder-stm32f411`, and
   asks the firmware engineer for a peer review that checks the
   `embedded-driver` edit and those numbers, and runs `just build-esp32`,
   which CI does not.

   **Recommendation:** this split, with routing building A–C and ml building
   E, each named as out of lane in its description, and Ben signing off
   every Rust PR but T. A's out-of-lane part is two match arms and twelve
   generic lists, so its review is short. For D the routing role file says
   to write the router half (the accessor, in A) and file the rest, so
   routing files D as an issue and Ben picks its builder. The alternative,
   leaving the out-of-lane crates unbuilt until a lane owns them, leaves the
   design unbuildable: not even A compiles without driver-core.
5. **Constants.** `REPORT_EVERY_FRAMES` 16; report period
   `clamp(4 × gap, 2 s, 120 s)`; `timeout = 4 × period + 1 s` (2 when this was
   accepted; raised by wf-qn7w); groups of 8,
   timed from their last send; ring 64; `MIN_JUDGED` 8; `RATIO_HALF_LIFE_MS`
   60,000; alarm below 0.5 with 16 judged, clear above 0.7; receiver rows
   released after 120 s without an advance; data tag 8 bytes, report tag 16,
   neither on an open mesh;
   rows 16 and 32 on a host, 0 on a board. **Recommendation:** accept them.
   They are configuration, not wire (except the two tag lengths), the sim
   reference pins the timing ones, and the sim runs of §7 are where
   they get tuned.
6. **Where tracking is switched on, and how wide the header is.**
   - **Per link (recommended)**: a `track_data` bit per interface, default
     off, decided at the source from the interface the frame is pinned to
     leave on (§3.1). It lets an operator track over UDP, VPN and Ethernet,
     where the header is about 1.5% of a frame, without paying about 30%
     more airtime on LoRa. It keeps the reason per-flow tracking was refused: within a
     first hop on a tracked interface every frame is tracked, so no ratio
     can be made to read better than the delivery it measures. **Its cost**
     (§4.2): any insider that can attract a source's route through any of
     its first hops on an untracked interface, by inflating the TQ it
     advertises toward the destination from anywhere downstream, drops that
     flow unwatched, which mesh-wide tracking would have caught. It need not
     neighbour the source. S.4's expected PARTIAL holds only with tracking on
     every interface; with any interface untracked, that insider is a GAP
     (§4.4, §7.4). The metric shows the flow leaving its
     tracked links, and no alarm fires, because an honest failover to a
     LoRa backup looks the same. It also saves bytes only on the source's
     own first hop: the header travels end to end, so a flow that leaves on
     UDP still pays on a LoRa hop further on.
   - **Mesh-wide** (the previous draft, §8.O): no escape route for an
     insider, but on a mesh with any LoRa an operator chooses between paying
     on LoRa and watching nothing.
   - **Header width (recommended: an 8-byte data tag, §4.1)**: a 31-byte
     header on an authenticated mesh, 22 over `Unicast`; separate untagged
     types on an open mesh (23 bytes, 14 over, and a 31-byte report); and
     32-bit `epoch` and `seqno`.
     - **A 4-byte data tag** (27 bytes, 18 over) saves 5 ms of 251 at SF7,
       21 ms of 800 at SF9 and nothing at SF12. Its real price (§3.1): one
       forged frame, an expected 2³² online guesses paid once (about 50 days
       at 1,000 frames/s over UDP, a few days at 10,000), names a far-ahead
       epoch or seqno and holds a false "lost" against every honest first
       hop of that `(S, D)` pair until the certificates change, because the
       forgery can then be replayed by anyone. Closing that at 4 bytes needs
       a confirmation rule that only multiplies the price by *k* and adds a
       second epoch to every receiver row (§4.1). I recommend 8 bytes.
     - Narrowing either counter saves 2 bytes, no airtime at any spreading
       factor, and costs a mid-run durable write and a resync of every flow
       per wrap (`seqno`), or a likely epoch reuse after a lost counter
       (`epoch`).
     - `DeliveryReportOpen` (0x12) is a type you did not ask for. If you
       would rather have fewer types, a zero-tagged 0x10 on an open mesh
       costs 16 bytes more per report and nothing else.

## 10. Key file map

Each entry names its PR from §9.4.

- `libs/batman/src/wire.rs` (A): `BatmanPacketType` (add 0x0f–0x12), new
  `BatmanUnicastTrackedPacket`, `BatmanUnicastTrackedOpenPacket`,
  `BatmanDeliveryReportPacket` and `BatmanDeliveryReportOpenPacket` (the
  report types share the unicast prefix, which is all a relay reads).
- `libs/batman/src/engine.rs` (A): `handle_unicast` matches both tracked
  types and both report types. `select_path`,
  `effective_tq`, the OGM re-flood and `next_hop_unproven_ok` are not
  changed.
- `libs/interfaces/src/lib.rs` (A): `define_profile!` gains `tracked_dests`
  and `reporting_sources`, optional, 0 when omitted.
- `libs/wayfinder/src/lib.rs` (A): `router_for!` passes the two capacities;
  `handle_local` picks the header from the egress interface's `track_data`
  (B) and the mesh mode, and feeds the source ledger; it returns the
  interface it resolved and refuses one whose transmit gate is off
  (`LocalSendError::TxGated`, B, §3.1), and `router_ops.rs`'s
  `RouterWrites::handle_local` follows (B); the
  local-delivery path feeds the receiver ledger; `poll` emits due reports and
  judges timeouts. `link_may_tx`, the rx data gate and `inner_offset` gain
  explicit arms (§3.7). `set_boot_epoch`. The host profile sets 16 and 32
  rows. The ledger paths sit behind the const capacities, so a zero-row
  profile links none of them (§3.1).
- `libs/wayfinder/src/delivery.rs` (A): both ledgers.
- `libs/wayfinder/src/tracked.rs` (A): both frame builders, the tag checks and
  the metric accessors.
- `libs/wayfinder/src/auth/end_to_end.rs` (T): `tag_data`/`verify_data` and
  `tag_report`/`verify_report` over `frame_tag` and
  `NeighborKeys::pairwise_key`.
- `libs/wayfinder-driver-core/src/lib.rs`: `required_proof` gains
  `RequiredProof::Tag` arms for the four types (A, since the match has no
  wildcard); `plan_dispatch` (B) refuses a tracked frame over the egress link's
  `max_frame_len` and voids its seqno (§4.1).
- `libs/wayfinder-driver/src/driver.rs` (4 impls),
  `libs/wayfinder-server/src/adapter.rs` (4) and `router_handle.rs` (3),
  `libs/wayfinder-embedded-driver/src/lib.rs` (1) (A): each generic impl
  over `CentralRouter` takes the two new const capacities and passes them
  through. No behaviour change (§3.2, §9.4).
- `libs/wayfinder-driver/src/driver.rs` and
  `libs/wayfinder-tick-driver/src/lib.rs` (B): dispatch the frame
  `handle_local` returns as `Egress::Iface(i)` when it names an interface,
  `Egress::Auto` otherwise (§3.1).
- `libs/wayfinder-alarm`: `AlarmKind::DataNotDelivered` (B) and
  `AlarmKind::DeliveryEpochLost` (C, with the code that raises it); `libs/wayfinder/src/features.rs`'s
  `LinkFeatures` gains `track_data`, default off (B).
- `bins/wayfinder-tap` (C): the boot-counter file (identity public key +
  `u32`) over `wayfinder-storage`'s `FileStore`, read, bound-checked,
  advanced and written before the router is started (§3.1).
- Protos, `wayfinder-server`, `wayfinder-client`, `bins/wayfinder-tui` (D):
  §5's management read.
- `libs/wayfinder-tick-driver` and `libs/wayfinder-py` (E): pass the epoch
  through; `delivery_ratios()`. `libs/wayfinder-shark` (E): dissect the
  four types.
- `sim/src/wayfinder_sim/forge.py` (F): the four packet types. `sim/src/wayfinder_sim/insider.py` (F) classifies
  only `PACKET_BCAST`, `PACKET_UNICAST` and `PACKET_MCAST` as data
  (`DATA_PACKET_TYPES`), so 0x0f and 0x11 must be added there or every insider
  scenario silently stops dropping tracked data; plus the primitives of
  §7.4.
- `sim/src/wayfinder_sim/delivery.py`, `sim/scenarios/delivery_reports.py`
  (shipped with this doc): the reference ledger and §3.5's numbers.
- No board file (§9.4). `wayfinder-embedded-driver` changes only in the
  generic list above.
