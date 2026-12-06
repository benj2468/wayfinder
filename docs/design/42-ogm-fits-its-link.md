# 42 — An OGM that fits the link it goes out on

**Status:** Proposed. Fixes #233. §9 has two decisions for Ben, each with a
recommendation. No code until it is accepted.

**Scope:** `libs/wayfinder-driver-core` (`poll_due_ogms`, `plan_dispatch`'s
callers), the three shells that call them (`wayfinder-driver`,
`wayfinder-embedded-driver`, `wayfinder-tick-driver`), and one helper in
`libs/wayfinder/src/auth/` that removes `Revoke` TVLVs from an OGM tail.
**Not touched:** the `LinkT` trait (the cap is read from the existing
`FanOut::max_frame_len`), any wire format, `libs/blue`'s 270 B ceiling, and
`RenewReq`'s size (#235, which the security engineer is fixing in design 24).

## 1. Problem

BLE refuses any assembled frame over `MAX_REASSEMBLED_LEN` = 270 B
(`libs/blue/src/frame.rs`). For legacy advertising that ceiling is fixed by
the wire: a 4-bit fragment count × 18 B per fragment. `BleSendMode::Legacy`
is the default, and `Both` is held to legacy's ceiling as well.

The authenticated frame lengths below include the 14 B link header. They are
pinned by `authenticated_frame_lengths_on_the_wire_are_pinned` (#234). A
`Revoke` TVLV is 4 B of header plus a 92 B `RevocationRecord`, so 96 B.

| OGM | Bare | + 1 revocation | + 2 | + 4 (`MAX_REVOKE_PER_OGM`) |
|---|---|---|---|---|
| full-cert, originated | 260 | **356** | 452 | 644 |
| full-cert, forwarded (+ `PrevSender`) | 270 | **366** | 462 | 654 |
| lazy, originated | 112 | 208 | **304** | 496 |
| lazy, forwarded | 122 | 218 | **314** | 506 |

Bold marks the first size over 270 B. `augment_ogm` attaches revocation
records up to `MAX_REVOKE_PER_OGM` and up to the room left in `tx_buffer`.
`tx_buffer` is sized for the largest link, not for the link the OGM goes out
on. So while a revocation is flooding, every OGM this node sends on a BLE
link is too large. `BleLink::send` returns `BufferFull` and the OGM is not
sent. The neighbours on that link lose this node's route, and the revocation
does not cross the link either, until the flood budget
(`REVOKE_FLOOD_BUDGET` = 6 OGMs) runs out. That outage happens exactly when
the revocation matters.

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
- Revocations still cross a capped link wherever one fits (lazy mode).

**Non-goals.**
- **Making full-cert distribution workable on legacy BLE.** A forwarded
  full-cert OGM is 270 B with nothing attached, so a multicast TVLV alone
  takes it over. Nothing the relay may remove is left in it: the certificate
  and signature are the originator's. §3.3 says what to do instead.
- **Raising BLE's ceiling** (§8, alternative A).
- **#235** (`RenewReq` is 283 B). That frame is directed and built once. Its
  fix is to shrink the request (design 24 revision, security lane).
- A general "every frame fits its link" rule for unicast and data frames.
  Their size is the payload's, and a refusal there is correct.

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
router.poll(now, &mut tx_buffer[..limit])
```

`LINK_HEADER_LEN` is 14 B, the `[dst][src][protocol]` that
`FanOut::max_frame_len` counts and the router's payload does not.

Nothing in the router changes. `augment_ogm` already stops attaching records
at `off + revoke_record > buf.len()` and keeps the budget of any record it
does not attach. So with a 256 B payload limit:

- **full-cert:** the 246 B payload goes out with no revocation attached. Six
  OGMs' worth of flood budget is left for this node's other interfaces. The
  BLE neighbours keep the route.
- **lazy:** one record is attached (98 + 96 = 194 B ≤ 256 B). The revocation
  crosses BLE at one record per OGM instead of four.

`poll_due_all` passes `caps` through. Each shell already holds a per-interface
`fan_out` array for `handle_link_result`, so it hands the same slice in.

**If the cap is too small even for the certificate and signature,**
`augment_ogm` returns `None` and `poll` suppresses the emission with its
existing `warn!`. Today the same OGM is built and then refused at `send`.
The outcome is the same, but the log now names the cause. On a full-cert node this happens
when its own multicast TVLV takes a 260 B OGM over 270 B (§3.3).

### 3.2 Part 2: trim revocation records from a forwarded OGM on a capped link

A forwarded OGM is built once and sent on every interface. When the relay
heard it on an uncapped link (UDP, 802.15.4 at 2048 B), it can carry up to
four `Revoke` TVLVs, and then the copy for a BLE interface is refused.

Removing those records from **that interface's copy** loses nothing:

- **They are not covered by the OGM's signature.** `signed_message` signs
  `SIG_DOMAIN ‖ orig ‖ seqno ‖ cert` only (`auth/ogm.rs`). Each
  `RevocationRecord` carries the root's own signature. The receiver verifies
  the OGM unchanged, and it verifies each record it does receive on its own.
- **The relay re-floods them itself.** Ingesting an OGM tail
  (`revocation.rs`, `ingest_revocations_from_tail` → `ingest`) stores each
  newly verified record with `REVOKE_FLOOD_BUDGET`, and the relay's own OGMs
  carry it from then on.
  Part 1 sizes those OGMs for the capped link.

What the trim costs is latency. Across that one link, the record moves at the
relay's own OGM cadence instead of at forwarding speed. It is not lost.

Mechanism: in each shell's dispatch loop, before `send` on interface `idx`
with a declared cap below `plan.payload().len() + LINK_HEADER_LEN`:

1. send to every uncapped or fitting target first (the shells already loop
   over `plan.targets()`, so this is an ordering change);
2. then call `wayfinder::auth::trim_revocations(buf, len, limit) -> usize`.
   It compacts the TVLV tail in place, dropping `Revoke` records from the
   last one backwards until the frame fits or none are left. It rewrites
   `tvlv_len` and returns the new length. `PrevSender`, which sits after
   them, moves down intact;
3. send the trimmed copy if it now fits. Otherwise trace
   `"drop: frame exceeds link cap"` and skip it. That is the same outcome
   as today's `BufferFull`, but logged at the decision instead of inside
   the driver.

In place, so no second buffer, and no stack growth on a board. This needs
checking with `just stack-budget` in the PR. Only OGMs
(`BatmanPacketType::Ogm`) are trimmed. Any other frame type that does not
fit takes step 3's drop.

Parts 1 and 2 are separate PRs. Part 1 alone ends the route outage on the
originator's links, and it is the smaller and more certain change.

### 3.3 Full-cert on legacy BLE: say so at startup

After Parts 1 and 2, full-cert distribution on a legacy BLE link still has
10 B of headroom on a forwarded OGM and 0 B on a forwarded OGM that also
carries a multicast TVLV. It cannot carry a revocation at all. The
`libs/blue` docs already call lazy distribution "the intended shape for a
constrained link like this one".

`wayfinder-tap` logs one startup `warn!` when auth is on,
`lazy_cert_distribution` is false and any link is `Ble` in `Legacy` or
`Both` mode. A warning, not a refusal: a two-node bench pair with no
multicast and no revocations works, and refusing to start would break it for
no gain. The boards have no BLE mesh link configured by default and need
nothing.

## 4. Correctness and edge cases

- **Flood budget accounting.** `floods_left` is spent per attached record
  (`augment_ogm`), so a BLE poll that attaches nothing spends nothing. A
  node with **only** BLE links in full-cert mode then never spends its
  budget and never re-floods the revocation. That is the §3.3 case, and
  the startup warning names it.
- **Uncapped links are unchanged.** `None` from `fan_out` (every
  point-to-point carrier) leaves `limit = tx_buffer.len()`, as today. A
  host's UDP multicast link declares `MAX_LINK_FRAME_LEN`, the size of the
  host's `tx_buffer`, and the `min` keeps it unchanged too.
- **`plan_dispatch`'s trailer reservation** is not affected. The limit
  applies only to the slice `poll` builds into, and dispatch still gets the
  whole buffer. OGMs are broadcast and carry no directed trailer.
- **Trim on a malformed tail.** The relay has already parsed and verified
  this tail before forwarding it. Still, `trim_revocations` walks TVLV
  headers with checked arithmetic, and on any inconsistency it returns the
  input length unchanged. The frame is then dropped at step 3, never sent
  half-rewritten. It panics on no input, since the bytes are from the air.
- **Mixed firmware.** No wire change. An old relay keeps refusing oversized
  copies. A new one sends a smaller, valid OGM that any version parses.

## 5. Security

A relay that removes `Revoke` TVLVs gains no new power: any relay could
always drop the whole OGM, or forward it with the unsigned tail altered.
Records are trimmed only where they could not have been delivered, and the
relay's own re-flood keeps the revocation moving. Part 1 removes a real
degradation: today, revoking any member silences the route on every legacy
BLE link of every full-cert node for six OGM intervals.

## 6. Observability

- `trace!(iface_idx, removed, len, "trimmed revocations for link cap")` in
  Part 2, and `"drop: frame exceeds link cap"` when the trim is not enough.
- No new metric. A refused send already counts against the link once #213
  surfaces a link's own counters. With this design those refusals should
  fall to zero on BLE in lazy mode. That check belongs in the Part 2 PR.

## 7. Tests (written first)

Part 1, `wayfinder-driver-core`:
- `an_ogm_with_a_pending_revocation_fits_a_capped_link`: auth on, full-cert,
  one revocation pending, two interfaces, one capped at 270. The capped
  interface's emitted payload is ≤ 256 B with no `Revoke` TVLV. The uncapped
  one carries the record. Red today: both carry it.
- `a_lazy_ogm_on_a_capped_link_carries_what_fits`: lazy, two pending
  records. The capped copy carries exactly one.
- `an_uncapped_interface_is_built_as_before`: `None` caps give byte-identical
  output to today's `poll_due_ogms`.

Part 1, end to end (`libs/blue` with `wayfinder-test`, the test #233 asks
for): a full-cert pair over a `GenericBleLink` with a revocation flooding
keeps its route throughout. Red today.

Part 2, `wayfinder` (`trim_revocations`) and `wayfinder-driver-core`:
- trimming keeps `PrevSender` and every non-`Revoke` record byte-identical,
  rewrites `tvlv_len`, and the trimmed OGM still verifies;
- a forwarded full-cert OGM carrying two records, heard on an uncapped link,
  goes out intact on the uncapped link and trimmed on the capped one;
- a fuzz-style property test: arbitrary tails never panic, and the output is
  either the input or a valid tail no longer than it.

Boards: `just build-nrf52840`, `just clippy-nrf52840`, `just stack-budget`.
Quote flash before and after for each board the shared crates reach. No HIL
run is needed for Part 1. The BLE timing does not change, only what is
handed to `send`.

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
  revocations (§3.3), but not sufficient.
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

## 9. Decisions for Ben

1. **Part 2, or Part 1 only.** Part 1 ends the outage of the originator's own
   route. Part 2 makes a dual-homed relay forward the routes of the far side
   of the mesh over BLE during a revocation flood, at the price of an in-place
   TVLV rewrite in three shells. **Recommendation: both, Part 1 first.** A
   gateway that bridges UDP and BLE is the deployment this mesh is built
   for, and it is exactly where Part 1 alone leaves a hole.
2. **Who implements it.** `wayfinder-driver-core` has no owning role, and
   `trim_revocations` sits in `libs/wayfinder/src/auth/`.
   **Recommendation:** the firmware engineer takes Part 1 and the §3.3
   warning (BLE is this lane's medium, and the end-to-end test is a
   `libs/blue` test), with the routing engineer reviewing the driver-core
   change. Part 2's `trim_revocations` goes to whoever owns
   `libs/wayfinder/src/auth/`.

## 10. Key files

- `libs/wayfinder-driver-core/src/lib.rs`: `poll_due_ogms` (~l. 999),
  `poll_due_all` (~l. 1311), `plan_dispatch` (~l. 1442).
- `libs/wayfinder/src/auth/ogm.rs`: `augment_ogm` (the revocation loop,
  ~l. 130), `signed_message`.
- `libs/wayfinder/src/auth/revocation.rs`: `ingest_revocations_from_tail`
  and `ingest`, which gives a new record `REVOKE_FLOOD_BUDGET`.
- `libs/wayfinder/src/link.rs`: `FanOut::max_frame_len`.
- `libs/wayfinder-embedded-driver/src/lib.rs` (~l. 716, 1099),
  `libs/wayfinder-driver/src/driver.rs` (~l. 1448),
  `libs/wayfinder-tick-driver/src/lib.rs` (~l. 444): the `poll_due_*` call
  sites and each shell's per-target send loop.
- `libs/blue/src/frame.rs`: `MAX_REASSEMBLED_LEN`, unchanged.
- `bins/wayfinder-tap/src/main.rs` (~l. 390): the BLE link builder, where
  §3.3's warning goes.
