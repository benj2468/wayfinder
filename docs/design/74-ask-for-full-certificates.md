# 74 — A node that cannot keep its neighbours' certificates asks for them in full

**Status:** Proposed. Answers wf-mxdr. Merging this doc accepts §9's
recommendations, and §9.1 recommends *not* building the record now (option B).

**Scope:** `libs/wayfinder/src/auth/` (`OgmAuth`): one new zero-length TVLV
record in a node's own lazy OGMs, a little state on each side, and the call
that feeds it from `CentralRouter::authenticate_inbound`
(`libs/wayfinder/src/lib.rs`). In `libs/batman/src/wire.rs`: the record's
type byte, and one more type in `passes_a_relay`, so relays drop it. **Not touched:**
the signature and what it covers, `CertReq`/`CertReply`, the request budget
(design 39 §4.1), the capacity profiles, and a mesh with lazy distribution off
(the default). That mesh sends full certificates already and never emits or
reads the new record.

## 1. Motivation

With lazy distribution, an OGM carries an 8-byte fingerprint in place of the
156-byte certificate. A receiver checks the signature against the certificate
it holds for that fingerprint. Without the certificate it cannot verify the
OGM, so it drops it and does not pass it on. Design 39 §4.3 has two rules for
meshes whose caches do not hold everyone:

1. A node whose own cache is full sends its certificate in full.
2. A node sends 8 full OGMs after it accepts a `CertReq`.

§4.3 names the case neither rule covers. **One small board among nodes with
room.** The other nodes' caches never fill, so rule 1 never fires for them,
and they send fingerprints. The board cannot keep their certificates: its
slots are all held (`RefusedFull`) or keep being displaced. Its request budget
(2, then 1 per 30 s, for all originators together) feeds rule 2 too slowly to
cover 15 neighbours. Between full certificates the board has no route to some
of them. Measured in wf-mxdr: 24 radios in range, the board with 8 slots, the
rest with 64, seeds 0–19, 60 s:

| certificates | board → others | others → board | runs with a 20 s outage |
|---|---|---|---|
| lazy, before #594 | 98.3% (95.4%) | 98.8% (78.7%) | 7 of 20 |
| lazy, with #594 | 97.2% (92.8%) | 99.7% (93.3%) | 10 of 20 |
| full, the default | 100.0% (99.3%) | 98.9% (86.2%) | 0 of 20 |

With full certificates the board refuses the key but still verifies the advert
that carries the certificate, so it keeps the route. Only the node that cannot
keep the certificates knows this. Its neighbours cannot tell, so the node has
to tell them.

What is lost without a fix: on a lazy mesh, any board smaller than the mesh
around it loses routes to whole neighbours for tens of seconds. The workaround
today is to keep lazy distribution off on such a mesh (design 39 §4.3).

**Hypothesis, not measured:** an insider holding one certificate per slot
could cause the same outages on purpose, by filling the board and keeping
newcomers out of its routes. wf-mxdr found this by reading the code; no
simulation has run it. With full certificates it would keep out only their
keys.

## 2. Threat model

- **Attacker:** an insider with one or more certificates, or an outsider in
  range that can record and replay members' frames and spoof any link source.
- **Must not get:** member airtime beyond what lazy distribution off already
  costs (the default), or a way to make a node lose a route it has today.
- **Keeps, as today:** filling a node's slots with its own certificates
  (`hold_key`). After this design that costs the newcomers their keys but not
  their routes, as it does with full certificates.

## 3. Goals and non-goals

**Goals.** In the wf-mxdr layout, a lazy mesh delivers what full certificates
deliver: no run with a 20 s outage. A mesh where every cache fits sends no more
than today. Older nodes interoperate unchanged.

**Non-goals.**
- Originators more than one hop away. Their OGMs reach the board through a
  relay and carry whatever the originator chose. The originator never hears the
  board's record (§4.3), and the board's fetches and rule 2 still apply. A
  board among many multi-hop originators should still run with lazy
  distribution off. §4.3 of design 39 already says so, and this design does
  not change that.
- Making the record authenticated (§5.3 has the reason).
- Any change to which certificate a full cache keeps.

## 4. Design

### 4.1 The record

A new TVLV type, **`CertWanted = 0x85`** (`batman::wire::TvlvType`), version 0,
length 0: 4 bytes on the wire, the header alone. (0x84 is `PrevSender`, which
#660 renames `RouteVia`; 0x85 is the next free byte either way.) Design 48
proposed 0x85 for `RevDigest`, and `03-revocation-durability.md` still says
so, but design 48 is superseded and was never built, so 0x85 is free. The
implementation PR corrects that line in design 03.

It means: *the sender cannot keep its direct neighbours' certificates, so send
it yours in full on this link.*

### 4.2 Who sends it

`OgmAuth` keeps `cert_wanted_at: [u32; MAX_INTERFACES]`, per interface the
monotonic second of the last time it **refused or displaced the keys of a
neighbour it heard directly on that interface**. That happens in
`admit_neighbor` with `relayed == false`, when the call returns
`Cached::RefusedFull` or takes the displacement branch. The OGM path
(`verify_ogm_heard`) is where `relayed` and `iface_idx` are known, so it sets
the entry from there. A `CertReply` admission does not count, since its
originator may be several hops away.

While `now - cert_wanted_at[iface_idx] < CERT_WANTED_HOLD` (60 s),
`augment_ogm_lazy` appends the record to the OGMs this node originates on
that interface. **The record is placed last, after everything else in
`augment_ogm_with_cert_record` has been decided**: the certificate or its
fingerprint, the groups, and a revocation's turn (`gives_way`). It goes in
only if the OGM still has 4 bytes of room after that; otherwise this OGM goes
without it. So the record never pushes out the certificate, the groups or a
revocation: it is not counted in `short`, and it changes none of the choices
made before it. Leaving it out of one OGM costs nothing, since the honouring
window (§4.3) survives four missed ones. A node with lazy distribution off
never sends it.

60 s is two refill periods of the request budget. That is long enough that
one quiet minute between refusals does not make the ask flap, and short
enough that a node whose mesh shrinks stops asking within a minute.

### 4.3 Who acts on it

In `authenticate_inbound`, beside `note_neighbor_hash`, after an OGM has
**verified**:

- `auth.note_cert_wanted(frame.src, iface_idx, i_max, &frame.payload)` checks
  whether the OGM carries `CertWanted` and whether `frame.src` is its
  originator. A relayed copy is ignored, because the board does not hear
  relayed originators' own OGMs as direct neighbours (§3).
- If so, it sets `cert_wanted_until[iface_idx] = now + 5 × i_max` for that
  interface. That is the window `set_hash.rs` gives a neighbour's hash row
  (`SILENT_INTERVALS`, 5), so the ask survives four lost OGMs in a row.

`augment_ogm_lazy` then picks `CertForm::InTurn` on an interface whose
`cert_wanted_until` has not passed, ahead of the fingerprint: the same form as
a full own cache, and the same form `augment_ogm` sends with lazy
distribution off (`ogm.rs:136`). The order is: an announcement or beacon that
is due (`Whole`) → the ask or a full own cache (`InTurn`) → the fingerprint.

The ask is `InTurn`, not `Whole`, because the ask can last as long as the
board is full, and `Whole` puts the certificate ahead of the groups on every
OGM. On a link where both do not fit (BLE), every neighbour of the board would
stop naming its multicast groups for as long as it asks, and a replayed record
(§5.3) would let an outsider cause that. `InTurn` sends both where both fit,
which is every OGM on a wide link, and alternates them where they do not
(`keeps_certificate`, 9 in 19). That halves the rate the board verifies at on
such a link, but it is exactly what lazy distribution off sends, and the
"full, the default" row in §1, which had no outages, was measured with it.
Revocations still take their turn through `gives_way`, as for any OGM.

### 4.4 Relays drop it

A relay drops a `CertWanted` record from an OGM it passes on, as it does
`Revoke`. The record is about the sender's link, and nobody beyond it acts on
it. The drop goes in `passes_a_relay` (`libs/batman/src/wire.rs:355`), not
only in `stamp_prev_sender`, because three callers share that predicate:
`stamp_prev_sender`, `stamped_len` (which the re-flood sizes its buffer by,
`engine.rs:2764`) and `refresh_reflood` (`engine.rs:2841`). Changing one loop
alone would make `stamped_len` count 4 B too many. The predicate's doc comment
gains the reason, and `CertWanted` joins the type list of the `find_tvlv` fuzz
target. This is in `libs/batman`, the routing-engineer's crate, and it is the
whole of that change.

**An older relay** passes the record through unchanged. What that costs, by
link (OGM header 18 B; certificate record 160 B; fingerprint record 12 B;
signature record 68 B; a relay's `PrevSender` stamp 10 B):

- **BLE (256 B for the OGM).** Today a relayed OGM with the full certificate
  and no groups is 18 + 160 + 68 + 10 = 256 B, which is the "not one byte to
  spare" of `wire.rs:455`. With the record it is 260 B. The older relay's
  `fit_relayed_ogm` then has no groups to drop, so it puts the fingerprint in
  place of the certificate (`ogm.rs:68`). It does not return `None`, since the
  fingerprint form (110 B, +4) fits easily. With groups, the copy already took
  turns today, and with the record the cut falls the same way except when the
  groups were 4 B or less short of the limit.
- **Wider links (UDP and raw L2; 802.15.4 and raw LoRa, which reassemble
  512 B).** The 4 B fit; nothing changes but the bytes.
- **RYLR998 (240 B).** The full certificate never fits an OGM there
  (18 + 160 + 68 = 246 B), so the board's OGMs already travel with the
  fingerprint, and the record (106 B with it) fits.

So the only cost of an older relay is on BLE: while the board asks, a node
two hops away hears the board's OGMs through that relay with the fingerprint,
not the certificate. That node is not the small board, so by this design's
premise it has room: it holds the board's certificate already, or fetches it
once (`CertReq`) and keeps it. No route is lost beyond that one fetch, and the
cost goes when the relay is upgraded. An older receiver ignores a type it
does not know, as `find_tvlv` does today.

### 4.5 State and size

- Sender: `cert_wanted_at: [u32; MAX_INTERFACES]`, 32 B.
- Receiver: `cert_wanted_until: [u32; MAX_INTERFACES]`, 32 B.

`MAX_INTERFACES` is 8 (`libs/batman/src/lib.rs:87`), the size
`cert_announcements` already uses, so this is 64 B of RAM on every profile.
Sizing them by the profile's interface count would save at most 48 B on a
one-link board and add a const parameter to `OgmAuth`; not worth it. The implementation PR measures
the flash it costs on the WL55 against `scripts/footprint-budget.toml`, the
board whose budget is tightest.

## 5. Correctness and security

### 5.1 It costs no more than lazy distribution off

A node that honours the ask sends, on that one interface, exactly what it
sends with lazy distribution off: `CertForm::InTurn`, the form `augment_ogm`
uses. That is the default and the configuration every capacity number was
measured under. So no sender, honest or attacker, can push a node past its
non-lazy airtime. The board asks only on the interfaces where it refused a
directly heard neighbour (§4.2), and a neighbour honours only on the
interface it heard the ask on (§4.3), so interfaces nobody asked on keep
their savings.

### 5.2 A mesh that fits does not pay

A node sends the record only after it has refused or displaced a direct
neighbour's keys. In a mesh where every cache holds every neighbour, neither
happens, the record never goes out, and nothing changes. That is the
"64 everywhere" row of design 39 §4.3.

### 5.3 Why the record is not signed

The signature covers `orig`, the seqno, the revocation hash and the
certificate. Covering the record too would change the signed bytes, and every
older verifier would then reject the board's OGMs while it asks. That trades a
4-byte hint for the board's routes on every older node. Leaving it unsigned
costs the following:

- **An insider** can send the record without a reason. That costs its
  neighbours their lazy savings on one link (§5.1). It could already do the
  same with full certificates of its own and a `CertReq` every 2 s (design 39
  §4.3, *What a member or an outsider can force*).
- **An outsider** cannot make an OGM verify. It can append the record to a
  recorded genuine OGM and replay it with the originator as the link source.
  That keeps one interface on full certificates while it keeps replaying, the
  same residual a recorded `CertReq` gives today (design 39 §4.3). It has no
  new capability, and §5.1 bounds the cost.
- **Removing the record** from the air takes jamming, which design 09 already
  counts.

No one can make a node *lose* anything through the record. The worst it does
is turn lazy distribution off on one link.

### 5.4 What changes for the insider in wf-mxdr

The attack is a hypothesis (§1). If it holds, an insider that fills the
board's slots still keeps newcomers' keys out, so the board cannot tag
directed frames to them. It no longer keeps them out of the board's routes:
the board refuses, asks, and verifies their full adverts, as with full
certificates. This design does not claim it until a red-team case shows it,
and adds none.

### 5.5 Edges

- **Every node is a board.** Every full cache asks and every node sends
  `InTurn`. That is lazy distribution off, which is right for a mesh with no
  room for what it relies on (design 39 §4.3 reached the same conclusion for
  rule 1).
- **The board reboots.** `cert_wanted_at` starts at 0, so it stops asking
  until its first refusal, which comes within one beacon period of a full
  table.
- **The asker leaves.** Its neighbours' `cert_wanted_until` lapses after
  5 × `i_max`.
- **Unknown clock (`Clocked::Unknown`).** Both fields are monotonic seconds
  (`now_secs`), not wall time, so they work on a node with no wall clock.

## 6. Tests (red first)

In `libs/wayfinder/src/auth/ogm.rs` tests, with the existing `member` and
`bare_ogm` fixtures:

1. A lazy node whose cache refused a directly heard certificate puts
   `CertWanted` on its next OGM on that interface, and not on another. It
   stops 60 s after the last refusal.
2. A refusal that came through a relay (`relayed == true`), or through a
   `CertReply`, does not start the ask.
3. A node that verifies a directly heard OGM carrying `CertWanted` sends
   what `augment_ogm` sends on that interface (`InTurn`: on a 256 B buffer
   with 12 B of groups, both the certificate and the groups appear across 38
   OGMs, as in the existing BLE test), keeps the fingerprint on another
   interface, and goes back to the fingerprint after 5 × `i_max`.
4. A relayed copy carrying the record (link source ≠ `orig`) changes nothing.
   Neither does an OGM that fails to verify.
5. `stamp_prev_sender` drops the record, and `stamped_len(tail)` equals the
   length `stamp_prev_sender` writes for a tail carrying it (`libs/batman`
   wire tests).
6. With lazy distribution off, the record is neither sent nor read.
7. On a buffer with exactly enough room for the certificate (or the groups,
   or a revocation) but not 4 B more, the OGM with the ask on is
   byte-for-byte the OGM with the ask off: the record is what is left out.
   With 4 B more it carries the record and everything else unchanged.

A test in `libs/wayfinder-test` puts an 8-slot router among routers with room,
all on one switch, fills its slots, and asserts that it keeps a route to every
neighbour through a window in which today it loses one. That is the failing
test that pins wf-mxdr, marked `#[known_bug("wf-mxdr")]` in its own commit.

**Simulation.** Re-run wf-mxdr's 24-radio scene (`wf-22cc-hub/` on
`agent/security/small-board-lazy-certs-measure`) with the fix, 20 seeds. It
passes if no run has a 20 s outage (the full-certificate row) and the bytes
sent are no more than full certificates send. Re-run design 39 §4.3's
"64 everywhere" row as well, to show that a mesh that fits sends nothing more.

## 7. Observability

Every event that starts the ask already raises `TableSaturation` for
`neighbor_keys` (`report_full_table`), so an operator already sees it. A
`debug!` on each start and lapse of the ask, and on each interface that starts
or stops honouring one, is enough for a developer. No new metric: the
condition is the full table the alarm already reports.

## 8. Alternatives considered

- **Turn lazy distribution off when a board joins.** Nobody knows when one
  joins. This is today's workaround, as operator policy.
- **A bigger cache on the board.** Its RAM is the constraint (`NeighborKeys`
  is 360 B each). A verify-only ring of raw certificates (~190 B each) would
  only move the threshold, and it thrashes the same way.
- **Infer the need from repeated `CertReq`s.** The board's budget makes those
  rare (1 per 30 s across all originators). Each neighbour would hear one
  every few minutes, too seldom to infer anything from.
- **Use a bit of the OGM header.** `flags` and `reserved` carry the signed
  revocation hash (design 68 §3.2), so no bit is free.
- **Sign the record.** §5.3: older verifiers would drop the board's OGMs.
- **Ask with `Whole` rather than `InTurn`.** The board would verify on every
  OGM rather than on about half on BLE. But `Whole` is not what lazy
  distribution off sends: it puts the certificate ahead of the groups on every
  OGM, so on BLE the board's neighbours would stop naming their groups for as
  long as it asks, and an outsider could keep that up by replay (§5.3).
  `InTurn` is what full certificates do, and it is what removed the outages.

## 9. Decisions for Ben

1. **Record or no fix.** The facts that decide it:
   - **Bytes saved over "lazy off": none in wf-mxdr's scene.** All 23
     neighbours are on the board's one link, so all of them switch to full
     certificates while it asks, which is lazy off. The record saves bytes
     only where lazy keeps working beside it: nodes that are not the board's
     direct neighbours (148 B per OGM each, the certificate less its
     fingerprint), and a neighbour's interfaces the board is not on. What it
     buys is that the mesh turns lazy off by itself, on the board's links
     only, and only while the board is full.
   - **The advice does not go away.** §3 leaves originators two or more hops
     away out. A multi-hop mesh with more members than the board has slots
     still loses routes on the board with lazy on, record or not, so design
     39 §4.3's "leave lazy distribution off" stays for those meshes.
   - **No shipped configuration turns lazy on.** It is off by default, and
     nothing in `nix/` or `containers/` sets it. It is reached only by an
     operator: the node's YAML, or the dashboard's Security tab
     (`set_lazy_cert_distribution`) at runtime.

   The options:
   - **A. The record (this design).** Fixes the single-hop case of wf-mxdr
     automatically. Costs a wire type kept forever, the `libs/batman` line,
     eight tests and a sim run, and leaves the multi-hop advice in place.
   - **B. No fix now.** Close wf-mxdr by putting design 39 §4.3's sentence
     where the operator turns lazy on: the `lazy_cert_distribution` config
     doc (`Config::lazy_cert_distribution`, `libs/wayfinder/src/config.rs`)
     and the dashboard toggle's help text
     (`bins/wayfinder-web/src/components/security.rs`). The `TableSaturation` alarm for
     `neighbor_keys` already tells an operator that a node's cache is full,
     which is the condition. Revisit A if a shipped configuration turns lazy
     on beside a small board.

   **Recommend B.** The record saves nothing in the case it fixes, the
   operator still needs the advice for every case it does not fix, and no one
   runs lazy beside a board today. The cheapest complete answer is to make the
   advice impossible to miss. A stays specified here, corrected, so it can be
   built without a new design if that changes. If Ben merges this doc with B,
   its status becomes *Rejected* in the PR that does B, and decisions 2–4
   apply only if A is later chosen. Both files of B are outside the security
   lane (the routing-engineer's crate and the dashboard), so wf-mxdr records
   the work and it waits for Ben to assign it.
2. **Unsigned, bounded by §5.1.** Recommend unsigned. Signing it breaks every
   older verifier while the board asks.
3. **Relays drop it (§4.4).** Recommend dropping it: one type in
   `passes_a_relay`, and it saves 4 B per relayed copy, which on BLE is the
   difference between a relayed copy keeping its certificate or not. The
   alternative leaves `libs/batman` untouched and pays those bytes for good.
4. **Windows: 60 s to ask, 5 × `i_max` to honour.** Recommend these, for the
   reasons in §4.2 and §4.3.

## 10. Key file map

- `libs/batman/src/wire.rs`: `TvlvType::CertWanted = 0x85`, and the drop in
  `passes_a_relay`. `libs/batman/fuzz/fuzz_targets/find_tvlv.rs`: the new
  type.
- `libs/wayfinder/src/auth/mod.rs`: the two fields, `CERT_WANTED_HOLD`, and
  their initialisation in `with_capacities`.
- `libs/wayfinder/src/auth/pairwise.rs`: `admit_neighbor` (around line 791)
  reports a refusal or displacement with `relayed == false` to its caller.
- `libs/wayfinder/src/auth/ogm.rs`: `verify_ogm_heard` sets `cert_wanted_at`,
  `augment_ogm_lazy` (line 152) picks the form, and
  `augment_ogm_with_cert_record` appends the record last, if room is left.
- `libs/wayfinder/src/auth/set_hash.rs`: `note_neighbor_hash` (line 463) is
  the model for `note_cert_wanted`.
- `libs/wayfinder/src/lib.rs`: `authenticate_inbound` (line 2357) calls it.
