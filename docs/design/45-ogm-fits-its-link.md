# 45 — An OGM that fits the link it goes out on

**Status:** Accepted (merged in PR #237). Ben decided both §9 questions on
2026-12-08 (both parts; the linear five-PR order). Part 1 (§3.1, §3.2, §3.4,
§3.6) is implemented, with the changes noted in those sections and in §9.
Part 2 (§3.3, §3.5) is not. Fixes wf-233.

**Amended by design 68:** Part 2 is replaced by alternative F of §8, stripping
every revocation from a relayed OGM. Design 68 §4 has the measurements that §8
lacked.

**Scope:**
- `libs/wayfinder-driver-core`: `poll_due_ogms`, `poll_due_all`,
  `plan_dispatch` and `DispatchPlan`, plus one new `plan_deferred`.
- The three shells that call them (`wayfinder-driver`,
  `wayfinder-embedded-driver`, `wayfinder-tick-driver`). They pass a slice
  they already hold and loop over plans. They make no decision of their own.
- `libs/wayfinder`:
  - `CentralRouter::poll` learns which interface it builds for (§3.1);
  - `auth/revocation_list.rs` gains one byte per record (§3.2);
  - `augment_ogm`/`augment_ogm_lazy` change the order in which they pick
    records;
  - `poll`'s augmentation-failure `warn!` is latched (§3.4);
  - a new `auth::trim_revocations` removes `Revoke` TVLVs from an OGM tail
    (§3.5).

**Not touched:**
- `libs/batman`. The engine's unchecked write is guarded from the caller's
  side (§3.4).
- The `LinkT` trait. The cap is read from the existing
  `FanOut::max_frame_len`.
- Any wire format.
- `libs/blue`'s 270 B ceiling.
- `RenewReq`'s size (#235, which the security engineer is fixing in
  design 24).

## 1. Problem

Every broadcast medium in the tree declares a frame cap through
`FanOut::broadcast`:
- BLE: 270 B (`MAX_REASSEMBLED_LEN`, `libs/blue/src/frame.rs`). For legacy
  advertising, the wire fixes that ceiling: a 4-bit fragment count × 18 B
  per fragment. `BleSendMode::Legacy` is the default, and `Both` is held to
  legacy's ceiling.
- `rylr998`, `lora-link`, and `ieee802154`/`at86rf233`: 512 B each.

The authenticated frame lengths below include the 14 B link header. They are
pinned by `authenticated_frame_lengths_on_the_wire_are_pinned` (#234). A
`Revoke` TVLV is 4 B of header plus a 92 B `RevocationRecord`, so 96 B.

| OGM | Bare | + 1 revocation | + 2 | + 3 | + 4 (`MAX_REVOKE_PER_OGM`) |
|---|---|---|---|---|---|
| full-cert, originated | 260 | **356** | 452 | *548* | 644 |
| full-cert, forwarded (+ `PrevSender`) | 270 | **366** | 462 | *558* | 654 |
| lazy, originated | 112 | 208 | **304** | 400 | 496 |
| lazy, forwarded | 122 | 218 | **314** | 410 | 506 |

**Bold** marks the first size over BLE's 270 B. *Italic* marks the first size
over the 512 B cap. A lazy OGM fits 512 B with all four records.

`augment_ogm` attaches revocation records up to `MAX_REVOKE_PER_OGM` and up to
the room left in `tx_buffer`. `tx_buffer` is sized for the largest link, not
for the link the OGM goes out on. On a host it is 2048 B. So while a
revocation is flooding, an OGM that this node sends on a capped link can be
too large for it:
- on BLE, every full-cert OGM, and a lazy OGM carrying two or more records;
- on a 512 B LoRa or 802.15.4 link, a full-cert OGM carrying three or more
  records.

The link's `send` refuses the frame (`BufferFull`), and the OGM is not sent.

**What is established:**
- During the flood, up to `REVOKE_FLOOD_BUDGET` (6) consecutive OGMs from this
  node are refused on that link.
- The records they carry never cross it: each refused OGM still spends their
  budget.

**What is not established:** that the link's neighbours lose this node's
route. BATMAN purges after `MAX_MISSED_OGMS` (6) × the learned interval, with
a peak-hold interval estimate (`libs/batman/src/lib.rs`). Six misses sit on
that boundary, so the outage may cost a route or only a TQ dip. #233 marks
that consequence as unreproduced.

One observation, made while implementing Part 1 with the sizing turned off:
two full-cert nodes over `BleLink`, a fixed 30 ms advert interval and a fake
advertiser that loses nothing. Six adverts were refused, the neighbour heard
nothing for 150 ms, and it kept its route with the same TQ (245). This does
not settle the question for a real Trickle interval or a lossy link, where the
learned interval and the misses differ. No test in the tree records it, and
with the fix in place there are no refusals to repeat it with.

Part 1 is worth doing either way:
- the revocation itself does not cross the link today, and that is the
  failure that matters during a revocation;
- the refused sends are wasted airtime on the slowest medium.

Own OGMs are already built **once per interface**: `poll_due_ogms` calls
`router.poll(now, tx_buffer)` once for each due interface and emits the
result with `Egress::Iface(idx)`. So the information needed to size an OGM
for its own link is already present where the OGM is built. It just is not
passed in.

## 2. Goals and non-goals

**Goals.**
- An OGM this node originates is never refused by its own egress link because
  of something the router chose to attach.
- A forwarded OGM is not refused by a capped egress link because of
  revocation records that the relay is already re-flooding itself.
- Every pending revocation crosses every link that can carry one at least
  once, including on a node where faster links share its flood budget.
- No input, and no declared cap, makes the OGM path panic.

**Non-goals.**
- **Making full-cert distribution workable on legacy BLE.** A forwarded
  full-cert OGM is 270 B with nothing attached, so a multicast TVLV alone
  takes it over. Nothing the relay may remove is left in it: the certificate
  and signature are the originator's. §3.6 says what to do instead.
  *Done since, in §3.7.*
- **Raising BLE's ceiling** (§8, alternative A).
- **#235** (`RenewReq` is 283 B). That frame is directed and built once. Its
  fix is to shrink the request (design 24 revision, security lane).
- A general "every frame fits its link" rule for unicast and data frames.
  Their size is the payload's, and a refusal there is correct. §3.5 only
  moves where that refusal is logged.

## 3. Design

### 3.1 Part 1: build each interface's OGM to that link's cap

`poll_due_ogms` gains a `caps: &[Option<FanOut>]` parameter (the same slice
`handle_link_result` already takes). For interface `idx`:

```rust
let limit = caps
    .get(idx)
    .copied()
    .flatten()
    .map_or(tx_buffer.len(), |f| {
        f.max_frame_len.saturating_sub(LINK_HEADER_LEN).min(tx_buffer.len())
    });
if limit < router.ogm_floor() { /* §3.4 */ }
router.poll(now, idx, &mut tx_buffer[..limit])
```

`LINK_HEADER_LEN` is 14 B, the `[dst][src][protocol]` that
`FanOut::max_frame_len` counts and the router's payload does not.

`CentralRouter::poll` gains the interface index. It passes the index to
`augment_ogm` for §3.2 and uses it for nothing else.

`augment_ogm` already stops attaching records at
`off + revoke_record > buf.len()`. A record it does not attach keeps its
budget. So with BLE's 256 B payload limit:

- **full-cert:** the 246 B payload goes out with no revocation attached. The
  BLE neighbours get every OGM. The records go out on this node's other
  links. On a BLE-only full-cert node they do not go out at all (§3.6).
- **lazy:** one record is attached (98 + 96 = 194 B ≤ 256 B). §3.2 makes
  sure that across successive OGMs it is a different record each time. This
  holds up to 9 joined multicast groups. The multicast TVLV takes 4 B plus
  6 B per group, so with 10 the OGM would be 98 + 64 + 96 = 258 B, and a lazy
  node with 10 to 16 groups sends none of its revocations over BLE. §3.7 fixes
  that.

With a 512 B cap (498 B payload), a full-cert OGM carries two records and a
lazy one all four.

`poll_due_all` passes `caps` through. Each shell already holds a per-interface
`fan_out` array for `handle_link_result`, so it hands the same slice in.

### 3.2 Every record crosses every link at least once

`floods_left` is one counter per record (`revocation_list.rs`). Today every
attach decrements it, whichever interface the poll is for, and the loop
always starts from the first record with budget left. Part 1 alone does not
meet the third goal.

Take a lazy node with one UDP and one BLE interface and four pending records:
- each UDP poll attaches all four, and each BLE poll attaches only the first;
- record 1 runs out after about three rounds, while records 2-4 have three
  left;
- BLE then carries record 2 once or twice and record 3 perhaps once, and
  never carries record 4.

Each extra fast interface makes this worse.

**Mechanism.** Each `KnownRevocation` gains `crossed: u8`, a bitmask over
interface indices. `MAX_INTERFACES` is 8, so one byte covers every interface,
and a `const` assertion keeps it that way. On a poll for interface `i`,
`augment_ogm` attaches records in two passes, each in list order and both
bounded by `MAX_REVOKE_PER_OGM` and by the buffer:

1. records whose bit `i` is clear, whatever their `floods_left`;
2. then records with `floods_left > 0`.

Attaching a record sets bit `i` and decrements `floods_left` if it is above 0.
`upsert` of a new or replacing record starts it at `crossed = 0`.

**What this guarantees.** A record that has not yet crossed interface `i` is
the first thing an OGM on `i` carries, ahead of anything already sent there.
It stays eligible until it crosses, even after the shared budget is spent.
The capped BLE interface in the example carries records 1, 2, 3 and 4 on its
first four polls. Any number of fast interfaces sharing the budget does not
change that.

**What it costs:**
- A record is attached at most `REVOKE_FLOOD_BUDGET + MAX_INTERFACES` = 14
  times, so the flood still ends.
- One byte per held record. The `u8` sits beside `floods_left` in a struct
  whose 92 B record is byte-aligned, so `size_of` grows by exactly 1 B per
  slot. The PR quotes statics before and after on every board.
- A bit stays clear forever on an interface that can never carry the record:
  full-cert on BLE, a `tx_ogm`-off link, or an index with no link. That costs
  one skipped check per poll, and no traffic.

**What it does not do.** The mask is runtime state. A board that restores its
revocation list after a reset (#185) restarts every record at `crossed = 0`.
That re-floods each record once per link, which is the right thing after a
reset. A full certificate install (a new identity or a new anchor) does the
same, even for a record whose budget is spent; a renewal in place keeps the
mask. Eviction is unchanged. A record evicted while still owed to a link does
not cross that link, as with today's budget-based eviction.

"Crossed" means that an OGM carrying the record was built for the link, not
that a neighbour received it. Beside fast links that spend the budget, a
capped link may get one transmission of each record, and a lost one is not
repeated. Design 48 proposes how neighbours whose sets differ repair that.

### 3.3 Part 2: trim revocation records from a forwarded OGM on a capped link

A forwarded OGM is built once and sent on every interface. When the relay
heard it on an uncapped link (UDP at 2048 B), it can carry up to four `Revoke`
TVLVs, and then the copy for a BLE interface is refused. With three or more,
the copy for a 512 B link is refused too.

Removing those records from **that interface's copy** loses nothing:

- **They are not covered by the OGM's signature.** `signed_message` signs
  `SIG_DOMAIN ‖ orig ‖ seqno ‖ cert` only (`auth/ogm.rs`). Each
  `RevocationRecord` carries the root's own signature. The receiver verifies
  the OGM unchanged, and it verifies each record it does receive on its own.
- **The relay re-floods them itself.** Ingesting an OGM tail
  (`revocation.rs`, `ingest_revocations_from_tail` → `ingest`) stores each
  newly verified record with `REVOKE_FLOOD_BUDGET` and `crossed = 0`. §3.2
  then guarantees that the relay's own OGMs carry each one across every link
  that can take it, the capped link included. Part 1 sizes those OGMs for
  that link.

What the trim costs is latency. Across that one link, the record moves at the
relay's own OGM cadence instead of at forwarding speed. It is not lost.

**The decision lives in `wayfinder-driver-core`, not in the shells.** The
root `CLAUDE.md` puts a behaviour change in the core, with each shell doing
only I/O. `DispatchPlan::payload()` stays an immutable slice. The plan gains
one more output, and a second planning call continues from it:

```rust
impl<'a> DispatchPlan<'a> {
    /// Targets whose declared cap is below `payload().len()`.
    /// Copy, and borrows nothing.
    pub fn deferred(&self) -> Deferred;
}

/// Trim `buf` in place for the largest cap among `deferred`, and plan the
/// next tier. `None` once nothing is left to send.
pub fn plan_deferred<'a>(
    buf: &'a mut [u8],
    deferred: Deferred,
    caps: &[Option<FanOut>],
) -> Option<DispatchPlan<'a>>;
```

`plan_dispatch` gains `caps`. It splits the targets it resolves today:
- targets that are uncapped, or whose cap fits `send_len`, go in `targets()`;
- the rest go in `deferred()`.

`Deferred` carries the current length and that set. Each shell's dispatch arm
then becomes this loop, and makes no decision of its own:

```rust
let mut next = plan_dispatch(router, now, dst, protocol, egress, len, buf, n, caps);
while let Some(plan) = next {
    for idx in plan.targets() { /* send plan.payload() on idx */ }
    let deferred = plan.deferred(); // ends the borrow of `buf`
    next = plan_deferred(buf, deferred, caps);
}
```

`plan_deferred` does three things:

1. If the deferred set is empty, it returns `None`. If the frame is not a
   BATMAN OGM (the leading byte, read the way `plan_dispatch` already reads
   it), it traces `"drop: frame exceeds link cap"` for each deferred interface
   and returns `None`. Only OGMs are trimmed. Before, such a frame was handed
   to `send` and refused there; now it is dropped at the decision, with the
   reason logged.
2. Otherwise it takes the **largest** payload limit among the deferred
   interfaces and calls `wayfinder::auth::trim_revocations(buf, len, limit)`.
   That function compacts the TVLV tail in place and drops `Revoke` records
   from the last one backwards until the frame fits or none are left. It
   rewrites `tvlv_len` and returns the new length. `PrevSender`, which sits
   after the records, moves down intact.
3. The next plan's targets are the deferred interfaces whose limit is at least
   the new length. The rest stay deferred. If none fit, the
   `"drop: frame exceeds link cap"` trace is emitted for each, and the result
   is `None`.

**Two capped targets with different caps (512 and 270).** Tiers go from the
largest cap down:
- the uncapped targets get the untrimmed frame;
- the 512 B link gets it trimmed to 512, keeping every record that fits there;
- the 270 B link gets it trimmed further.

Trimming takes records from the back, so each tier carries a prefix of the
records that the tier above it carried. A record that a larger link can carry
is never stripped first for a smaller one.

The trim is in place, so there is no second buffer and no stack growth on a
board. The PR checks that with `just stack-budget`. Own OGMs never reach
`plan_deferred`: Part 1 already built them to their one interface's cap.

Parts 1 and 2 are separate PRs. Part 1 (§3.1, §3.2, §3.4) ends the refused
sends on the originator's own links and gets every record across them. It is
the smaller and more certain change.

### 3.4 A cap below the bare OGM: no emission, no panic, one warning

`produce_periodic_broadcast` (`libs/batman/src/engine.rs`) writes the OGM
header and the multicast TVLV into `tx_buffer` with no length check. Today
that holds as an invariant, because the buffer is a fixed array sized for the
largest frame. With Part 1, the buffer's length comes from whatever a link
declares.

**The floor.** The engine's largest write is:

  `size_of::<BatmanOgmPacket>()` (18 B)
  + `size_of::<BatmanTvlvHdr>()` (4 B)
  + 6 B per joined group, and no TVLV header with none

That is 118 B of payload, or a 132 B frame cap, for the 16 groups a node of the
default profile can join. `RouterOps` gains `ogm_floor()`, computed from the
groups joined now, so the floor always matches what the engine writes.

*Corrected 2026-12-27 (wf-ogmf).* The floor first counted every group the profile
has room for. The `host` profile holds 64, so every `wayfinder-tap` had a floor of
406 B, sent no OGM over BLE at all, and said so in a `warn!`.

**Who enforces it:** `poll_due_ogms`, which is in this design's scope. The
engine is not touched. When `limit < router.ogm_floor()`, it does not call
`poll` for that interface. It still calls `on_interface_emitted`, so the
Trickle timer advances and the due-set shrinks, exactly as for a `tx_ogm`-off
link today. No medium in the tree declares a cap under 132 B, so only a Linux
node in many groups gets there: 40 of them over BLE. A bounds check inside the
engine would be the belt-and-braces version. It is the routing engineer's
change to make, and this design does not need it.

**Logging.** A cap is configuration, so it is reported once, not once per
OGM interval:
- **Below the floor:** `poll_due_ogms` logs each skip at `trace!` as
  `"drop: link cap below ogm floor"`. The host shell also logs one `warn!` at
  startup, and when the joined groups change, for an interface whose cap is below `ogm_floor()`
  (`warn_undersized_links`). The other two shells do not:
  - embedded: a board's caps are constants well above the floor, and the check
    costs 370 B of flash;
  - tick: it has no links at construction. Its caller sets each cap later,
    through `set_fan_out`, so a check at construction would see none.
- **Above the floor but too small for the certificate and signature:**
  `augment_ogm` returns `None`, and `poll` suppresses the emission. On a
  full-cert node this happens when its own multicast TVLV takes a 260 B OGM
  over BLE's 270 B (§3.6). `poll`'s existing `warn!`
  (`libs/wayfinder/src/lib.rs`, "augmentation failed") would fire on every
  OGM interval for the life of the node. It is latched instead: a `bool` on
  `CentralRouter` makes the first failure a `warn!` and every later one a
  `trace!` with `iface_idx`. §3.6's startup warning already names the
  configuration to the operator.

### 3.5 Where Part 2's drops are logged

Part 2's `"drop: frame exceeds link cap"` trace replaces a refusal that
today happens inside `send`. The outcome is the same frame not sent. The
difference is that it is now logged where the decision is made, with the
interface and both lengths.

### 3.6 Full-cert on legacy BLE: say so at startup

> **Superseded by design 68 §3.4.** A full-cert node now sends its certificate's
> fingerprint in every second OGM while it owes a revocation that does not fit
> beside the certificate. So revocations do cross BLE, and the startup warning is gone.

After Parts 1 and 2, full-cert distribution on a legacy BLE link has:
- 10 B of headroom on a forwarded OGM;
- 0 B on a forwarded OGM that also carries a multicast TVLV.

It cannot carry a revocation at all. The `libs/blue` docs already call lazy
distribution "the intended shape for a constrained link like this one".

`wayfinder-tap` logs one startup `warn!` when all of these hold:
- auth is on;
- `lazy_cert_distribution` is false;
- any link is `Ble`, in any send mode: `blue` declares the same 270 B cap for
  all of them, `Extended` included.

A warning, not a refusal: a two-node bench pair with no multicast and no
revocations works, and refusing to start would break it for no gain. The
boards have no BLE mesh link configured by default and need nothing.

### 3.7 Certificate and groups in turn (added 2026-12-27)

An OGM that is too long for its link with everything in it leaves something out
there, on the node that sends it and on every relay (`wf-xw0d`, `wf-anmm`):

- **The certificate and the groups do not both fit:** about every second OGM
  carries the certificate and no groups, and the others the groups and the
  certificate's fingerprint. Which one goes by the sequence number modulo 19, so
  all relays choose alike and none keeps state. A link that meets only every
  second or eighth number still gets both kinds, never more than four of one in a
  row (`keeps_certificate`).
- **With lazy distribution** a node's own announcements and beacons always keep the
  certificate, since the OGMs between them name the groups. A node whose key cache
  is full wants its certificate on every OGM (`wf-22cc`), so there the two take
  turns. A relay always takes turns: it can't tell how often the originator sends its
  certificate. A lazy node's certificate therefore crosses such a relay on about half
  of its beacons.
- **A revocation is owed and does not fit:** every second OGM carries the
  fingerprint (design 68 §3.4), and leaves its groups out too if it must.

An OGM without a multicast record says "in no group", and receivers drop the
groups at once. So one that left them out says so, with version 2 in its `OgmSig`
record header, and receivers keep the groups they know. A record of its own would
not do: a relayed OGM with a full certificate is 270 B, BLE's whole frame. The mark
is no more signed than the groups are. An attacker that sets it on every copy keeps
old groups in place for as long as it goes on, as it can already by forging the list.
That wastes multicast airtime and gives no access.

**Cost.** A change of groups takes one more OGM on average to cross such a link, and
a newcomer hears of them and of the certificate that much later. A node in more
than 25 groups never fits them beside a signature on BLE, so nodes behind that link
send its multicast traffic as if it had joined none, and nothing says so
(`wf-g25b`). A relay's fingerprint can prompt certificate requests, also in a mesh with
full certificates. The budget of design 39 holds those to a burst and then one per 30 s
per node.

Turns on a relay delay the first routes of a mesh with lazy certificates. With 10 in a
row and one group each, all pairs had a route after 131 s (median of 200 runs), against
87 s if the relay kept every certificate. But then the groups of a node that sends its
certificate each time would never cross.

**Old and new nodes together.** A node from before this reads an OGM that left its
groups out as "in no group", so it drops the originator's groups on about every second
OGM. Update all nodes together.

**Measured** in the simulator, 300 s, 10% loss, a BLE hop between two halves of a mesh.
"Routes" is the share of pairs across the hop that have one, over the last 200 s:

| Mesh | Groups each | Certificates | Routes before | Routes now | BLE airtime now, extended adverts |
| --- | --- | --- | --- | --- | --- |
| 10 in a row | 0 | full | 99.9% | 99.9% | 0.22% |
| 10 in a row | 1 | full | 20.0% | 99.2% | 0.19% |
| 10 in a row | 4 | full | 0% | 99.8% | 0.17% |
| 10 in a row | 4 | lazy | 22.3% | 97.9% | 0.15% |
| 2 × 12 in range | 0 | full | 100% | 100% | 0.65% |
| 2 × 12 in range | 4 | full | 0% | 100% | 0.53% |
| 2 × 12 in range | 4 | lazy | 43.0% | 99.7% | 0.43% |
| 2 × 12 in range, 8 key slots | 0 | full | 66% | 66% | 0.57% |
| 2 × 12 in range, 8 key slots | 4 | full | 0% | 65% | 0.51% |

The last two rows are the case design 68 §8 left open: relays that swap another node's
certificate for its fingerprint, among nodes whose key caches are full (#594). There a
run mostly has all its routes or none, whether or not the nodes are in groups, so what
limits it is the cache (`wf-22cc`) and not the swap. The last row is 96 runs, the one
above it 24.

A mesh in no group sends the same bytes as before. One in groups now uses BLE for
adverts that BLE used to refuse. With full certificates that is still less than one in
no group uses, and with lazy ones a little more (0.43% against 0.39%). Only swapping
the certificate for its fingerprint was tried first: 34% of routes in the second row,
because the far side has no route yet to ask for the certificate over.

## 4. Correctness and edge cases

- **Flood budget accounting.** `floods_left` is still spent per attached
  record, so a poll that attaches nothing spends nothing. §3.2's `crossed`
  mask, not the budget, is what gets a record onto a capped link. A node with
  **only** BLE links in full-cert mode never attaches a record and never
  re-floods it. That is the §3.6 case, and the startup warning names it.
- **Every capped link is in scope, not only BLE.** The 512 B `rylr998`,
  `lora-link` and 802.15.4 links are in scope too. On a host (2048 B
  `tx_buffer`), a full-cert OGM with three records is refused by them today.
  Part 1 builds it with two. Part 2 trims a forwarded one. On a board,
  `tx_buffer` is already close to the link's cap, so little changes there.
  The PR states the board's numbers.
- **Uncapped and roomy links.** `None` from `fan_out` (every point-to-point
  carrier) leaves `limit = tx_buffer.len()`, as today. A host `UdpMulti` link
  declares `MAX_LINK_FRAME_LEN` (2048 B), so its limit is
  `(2048 - 14).min(2048)` = 2034 B, 14 B less than today's 2048. That is the
  correct value: a 2034 B payload plus the 14 B header is exactly the cap.
  Today's 2048 B allowance was 14 B more than the link could carry. The
  largest OGM is 654 B, so no OGM's bytes change on such a link.
  `an_uncapped_interface_is_built_as_before` pins that.
- **`plan_dispatch`'s trailer reservation** is not affected. The limit
  applies only to the slice `poll` builds into, and dispatch still gets the
  whole buffer. OGMs are broadcast and carry no directed trailer.
  `plan_deferred` trims only OGMs.
- **Trim on a malformed tail.** The relay has already parsed and verified
  this tail before forwarding it. Still, `trim_revocations` walks TVLV
  headers with checked arithmetic, and on any inconsistency it returns the
  input length unchanged. The frame is then dropped at §3.3 step 3, never
  sent half-rewritten. It panics on no input, since the bytes are from the
  air. It is fuzzed for a bounded few minutes before its PR.
- **Mixed firmware.** No wire change. An old relay keeps refusing oversized
  copies. A new one sends a smaller, valid OGM that any version parses.

## 5. Security

A relay that removes `Revoke` TVLVs gains no new power: any relay could
always drop the whole OGM, or forward it with the unsigned tail altered.
Records are trimmed only where they could not have been delivered. §3.2
makes the relay's own re-flood carry each one across every link that can
take it.

Part 1 removes a real degradation. Today, revoking any member means that a
full-cert node's next six OGMs are refused on every legacy BLE link it has.
The revocation never crosses those links, which is the failure that matters
during a revocation. Whether those neighbours also lose the node's route or
only see a TQ dip is still open (§1).

## 6. Observability

- `trace!(iface_idx, removed, len, "trimmed revocations for link cap")` in
  Part 2.
- `"drop: frame exceeds link cap"` when the trim is not enough, or when the
  frame is not an OGM.
- `"drop: link cap below ogm floor"` at `trace!` per skipped poll, plus one
  `warn!` per such interface at startup, on the host shell only (§3.4).
- `poll`'s augmentation-failure `warn!` is latched to once per node life
  (§3.4).
- No new metric. A refused send already counts against the link once #213
  surfaces a link's own counters. With this design those refusals should
  fall to zero on BLE in lazy mode. That check belongs in the Part 2 PR.

## 7. Tests (written first)

Part 1, `wayfinder-driver-core`:
- `an_ogm_with_a_pending_revocation_fits_a_capped_link`:
  - setup: auth on, full-cert, one revocation pending, two interfaces, one
    capped at 270;
  - expected: the capped interface's payload is ≤ 256 B with no `Revoke`
    TVLV, and the uncapped one carries the record;
  - red today: both carry it.
- `every_record_crosses_a_capped_link_beside_a_fast_one`:
  - setup: lazy, one uncapped and one 270-capped interface, four records
    pending;
  - expected: each record goes out on the capped interface at least once;
  - a second case uses three uncapped interfaces and one capped one;
  - red today: record 4 never does.
- `a_lazy_ogm_on_a_capped_link_carries_what_fits`:
  - setup: lazy, two pending records;
  - expected: the capped copy carries exactly one, and the next capped OGM
    carries the other.
- `a_cap_below_the_ogm_floor_emits_nothing_and_does_not_panic`:
  - setup: a cap of 64 B, and a node with `LOCAL_MCAST` groups joined;
  - expected: no emission, no panic, and the interface's Trickle timer still
    advances (`poll_due_ogms` terminates, and the next due time moves).
- `an_uncapped_interface_is_built_as_before`: `None` caps, and a 2048 B cap,
  give byte-identical output to today's `poll_due_ogms`.

Part 1, `wayfinder` (`revocation_list.rs`):
- the `crossed` mask is cleared by `upsert`;
- a record is attached at most `REVOKE_FLOOD_BUDGET + MAX_INTERFACES` times.

Part 1, end to end (`libs/wayfinder-test/src/ble_integration_tests.rs`, over
`blue`'s own `BleLink`; the test #233 asks for). The assertions are on the revocation and on the refusals, which are
certain, not on the route, which is §1's open question:
- **Lazy pair over a `GenericBleLink`, two revocations pending on A:** B ends
  up holding both records. Red today: every OGM carrying both is 304 B and is
  refused, and the records' budget runs out without either crossing.
- **Full-cert pair, one revocation pending on A:** no OGM A hands the BLE link
  is refused during the flood. Red today: six are.
- Neither case records B's route to A or its TQ. §1 has the one observation
  made of them, and what it leaves open.

Part 2, `wayfinder` (`trim_revocations`) and `wayfinder-driver-core`:
- trimming keeps `PrevSender` and every non-`Revoke` record byte-identical,
  rewrites `tvlv_len`, and the trimmed OGM still verifies;
- a forwarded full-cert OGM carrying two records, heard on an uncapped link,
  goes out intact on the uncapped link and trimmed on the capped one;
- three targets, uncapped, 512 and 270, with a four-record forwarded OGM:
  - the 512 copy carries a prefix of the records, and the 270 copy a prefix
    of the 512 copy's;
  - every copy verifies;
- a non-OGM frame over a cap is dropped by `plan_deferred`, and its uncapped
  targets still get it;
- a fuzz-style property test: arbitrary tails never panic, and the output is
  either the input or a valid tail no longer than it.

Boards: `just build-nrf52840`, `just clippy-nrf52840`, `just stack-budget`,
and `just build-loose-drivers`. Quote flash and statics before and after, at
`--release`, for each board the shared crates reach. The WL55 is the
tightest. No HIL run is needed for Part 1: the radio timing does not change,
only what is handed to `send`.

## 8. Alternatives considered

- **A. Raise `MAX_REASSEMBLED_LEN` for extended advertising.** Extended
  carries 15 × 231 B. A per-format ceiling would fit a full-cert OGM with all
  four records. Rejected for this fix: it helps only `BleSendMode::Extended`
  links, not the default (`Legacy`) or `Both`, which is held to legacy's
  ceiling by design 07 §11.1. It also grows the extended reassembler's RAM
  by 4 × the increase on every board. Worth its own decision once extended
  is the deployed mode.
- **B. Make lazy distribution mandatory on BLE (the issue's first
  direction).** Lazy alone still fails at two records (304 B), and design 39
  Part B announces the full certificate in lazy mode for three OGMs, which
  puts those OGMs back at 260 B. It is necessary for a BLE mesh that floods
  revocations (§3.6), but not sufficient.
- **C. Size every OGM to the smallest link the node has (the issue's second
  direction).** This is simpler than per interface, but it slows revocation
  on every fast link of a dual-homed node to BLE's one record per OGM, and
  it does nothing for forwarded OGMs. Part 1 costs the same code and
  penalises only the capped link.
- **D. A mesh-wide constant, `MAX_REVOKE_PER_OGM` sized for the smallest
  medium anywhere.** Fixes forwarding without Part 2, but every UDP and
  802.15.4 hop then pays BLE's limit. It also needs every node on the mesh to
  agree, which mixed firmware will not do.
- **E. A wider fragment count in BLE's legacy header.** A wire format
  change: every deployed board would have to be reflashed by hand, and an
  old receiver drops new fragments. Out of proportion to the problem.
- **F. Strip `Revoke` TVLVs from every forwarded OGM, on every link.** This
  is simpler than Part 2, because it needs no per-interface copy. It is
  rejected because it slows revocation on uncapped links, where forwarding
  is the fast path.

## 9. Decisions

Ben decided both questions on 2026-12-08, in each case as recommended:
**do both parts**, and **implement them in the linear order below**. The
options and reasoning are kept as they were put to him.

1. **Part 2, or Part 1 only.** Part 1 ends the refused sends of the
   originator's own OGMs and gets every record across every link. Part 2
   makes a dual-homed relay forward the far side's OGMs over BLE or a 512 B
   LoRa link during a revocation flood. Its price is an in-place TVLV rewrite
   and a second planning call (`plan_deferred`) in `wayfinder-driver-core`.
   The shells only loop over it. **Decided: both, Part 1 first.** A
   gateway that bridges UDP and BLE is the deployment this mesh is built
   for, and it is exactly where Part 1 alone leaves a hole.
2. **Who implements it, and in what order.** The work spans three lanes:
   `libs/wayfinder/src/lib.rs` and `router_ops.rs` are the routing
   engineer's, `libs/wayfinder/src/auth/` is the security engineer's, and
   `libs/blue` is the firmware engineer's. `wayfinder-driver-core` and the
   three shells have no owning role. **Decided: five PRs, one role
   each, in this order.** Each compiles and is green on its own, and each
   starts from the §7 tests named against it.
   - **Part 1, PR 1 (routing engineer, first).** `CentralRouter::poll`
     becomes `poll(now, idx, buf)` and passes `idx` to `augment_ogm` and
     `augment_ogm_lazy`, which take it and ignore it for now. The PR also
     adds `RouterOps::ogm_floor()` and the latch on `poll`'s
     augmentation-failure `warn!`. The two `auth/ogm.rs` signatures are its
     only out-of-lane lines. Its tests: `ogm_floor()` equals the largest
     write of `produce_periodic_broadcast` at the default profile, and a
     second augmentation failure logs at `trace!`, not `warn!`. No
     behaviour changes: driver-core passes the index it already has and
     the same buffer.
   - **Part 1, PR 2 (firmware engineer, after PR 1).** `poll_due_ogms`
     sizes each interface's buffer to its cap and enforces the floor, §3.6's
     startup warning goes in, and `libs/blue` gets the end-to-end test. It
     starts from `an_ogm_with_a_pending_revocation_fits_a_capped_link`,
     `a_lazy_ogm_on_a_capped_link_carries_what_fits`,
     `a_cap_below_the_ogm_floor_emits_nothing_and_does_not_panic`,
     `an_uncapped_interface_is_built_as_before` and both end-to-end cases.
     The end-to-end cases do not need the mask, because a pair has one
     interface each. This PR ends the refused sends, which is the bug #233
     reports.
   - **Part 1, PR 3 (security engineer, after PR 2).** The `crossed` mask in
     `revocation_list.rs` and `augment_ogm`'s two-pass order (§3.2). It
     starts from the two `revocation_list.rs` tests and from
     `every_record_crosses_a_capped_link_beside_a_fast_one`. That test lives
     in `wayfinder-driver-core` and needs PR 2's sizing to be red for the
     right reason, so this PR comes after PR 2 and carries the test as an
     out-of-lane file.
   - **Part 2, PR 4 (security engineer, after Part 1).** `trim_revocations`
     in `auth/`, with the trim-preserves-and-verifies test and the
     property test.
   - **Part 2, PR 5 (firmware engineer, after PR 4).** `plan_dispatch`'s
     caps, `plan_deferred`, and the `while let` loop in each shell, with
     the remaining Part 2 tests (forwarded intact and trimmed, the three
     tiers, the non-OGM drop).

   **As landed:** PRs 2 and 3 landed as one, #584, written by the
   firmware-engineer. PR 3's test needs PR 2's sizing to be red for the right
   reason. The security-engineer reviewed the `auth/` half and the
   routing-engineer the driver-core half, and the PR waits for Ben as PR 3
   would have.

   I recommend separate PRs over one role doing Part 1 whole. Each piece
   is then reviewed by the role that knows the invariants it touches: the
   router's `poll` path, the revocation flood, and the link caps. The
   chain is linear, so no two PRs edit the same function at once. PRs 1
   and 3 touch `auth/`, and so does PR 4, so each of them waits for Ben
   whoever writes it. PRs 2 and 5 touch `wayfinder-driver-core` and the
   host shells, which are outside every lane, so they list those files for
   Ben too. The routing engineer reviews the driver-core changes.

## 10. Key files

- `libs/wayfinder-driver-core/src/lib.rs`: `poll_due_ogms` (~l. 999),
  `poll_due_all` (~l. 1311), `plan_dispatch` (~l. 1442).
- `libs/wayfinder/src/auth/ogm.rs`: `augment_ogm` (the revocation loop,
  ~l. 130), `signed_message`.
- `libs/wayfinder/src/auth/revocation_list.rs`: `KnownRevocation`,
  `flood_budgets`, `upsert`.
- `libs/wayfinder/src/lib.rs`: `CentralRouter::poll` and its
  augmentation-failure `warn!` (~l. 2601).
- `libs/batman/src/engine.rs`: `produce_periodic_broadcast` (~l. 2609), the
  unchecked write §3.4's floor guards. Unchanged.
- `libs/wayfinder/src/auth/revocation.rs`: `ingest_revocations_from_tail`
  and `ingest`, which gives a new record `REVOKE_FLOOD_BUDGET`.
- `libs/wayfinder/src/link.rs`: `FanOut::max_frame_len`.
- `libs/wayfinder-embedded-driver/src/lib.rs` (~l. 716, 1099),
  `libs/wayfinder-driver/src/driver.rs` (~l. 1448),
  `libs/wayfinder-tick-driver/src/lib.rs` (~l. 444): the `poll_due_*` call
  sites and each shell's per-target send loop.
- `libs/blue/src/frame.rs`: `MAX_REASSEMBLED_LEN`, unchanged.
- `libs/rylr998`, `libs/lora-link`, `libs/ieee802154`: their
  `FanOut::broadcast(512)` declarations, unchanged.
- `bins/wayfinder-tap/src/main.rs` (~l. 390): the BLE link builder, where
  §3.6's warning goes.
