# 74 — A node that cannot keep its neighbours' certificates asks for them in full

**Status:** Proposed. Fixes wf-mxdr. Once accepted, the security-engineer
builds it. Merging this doc accepts §9's recommendations.

**Scope:** `libs/wayfinder/src/auth/` (`OgmAuth`): one new zero-length TVLV
record in a node's own lazy OGMs, a little state on each side, and the call
that feeds it from `CentralRouter::authenticate_inbound`
(`libs/wayfinder/src/lib.rs`). One line in `libs/batman/src/wire.rs`: the
record's type byte, and dropping it in `stamp_prev_sender`. **Not touched:**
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
around it loses routes to whole neighbours for tens of seconds. An insider
holding one certificate per slot can cause this on purpose (wf-mxdr,
*Security*): it fills the board and keeps newcomers out of its routes. With
full certificates it would only keep out their keys. The workaround today is
to keep lazy distribution off on such a mesh.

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
#660 renames `RouteVia`; 0x85 is the next free byte either way.)

It means: *the sender cannot keep its direct neighbours' certificates, so send
it yours in full on this link.*

### 4.2 Who sends it

`OgmAuth` keeps `cert_wanted_at: u32`, the monotonic second of the last time
it **refused or displaced the keys of a neighbour it heard directly**. That
happens in `admit_neighbor` with `relayed == false`, when the call returns
`Cached::RefusedFull` or takes the displacement branch. The OGM path
(`verify_ogm_heard`) is where `relayed` is known, so it sets the field from
there. A `CertReply` admission does not count, since its originator may be
several hops away.

While `now - cert_wanted_at < CERT_WANTED_HOLD` (60 s), `augment_ogm_lazy`
appends the record to every OGM this node originates, on every interface. It
is counted in the room calculation (`short` in
`augment_ogm_with_cert_record`) next to the fingerprint and the signature. If
it does not fit, it is left out: the record is a hint, and the fetch is still
there. A node with lazy distribution off never sends it.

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

`augment_ogm_lazy` then picks `CertForm::Whole` on an interface whose
`cert_wanted_until` has not passed, ahead of the fingerprint. The order is: an
announcement or beacon that is due → the ask → a full own cache
(`CertForm::InTurn`) → the fingerprint. The ask is `Whole`, not `InTurn`. The
board needs the certificate on every OGM, and `InTurn` would halve the rate it
verifies at. Revocations still take their turn through `gives_way`, as for any
full OGM.

### 4.4 Relays drop it

`stamp_prev_sender` drops a `CertWanted` record from an OGM it passes on, as
it does `Revoke`. The record is about the sender's link, and nobody beyond it
acts on it. Without the drop, every relayed copy of the board's OGMs would
carry 4 useless bytes across the mesh. This line sits in `libs/batman`, the
routing-engineer's crate. It is the whole of that change.

An older relay passes the record through unchanged: 4 bytes per relayed copy
until it is upgraded. An older receiver ignores a type it does not know, as
`find_tvlv` does today. Neither breaks anything.

### 4.5 State and size

- Sender: `cert_wanted_at: u32`, 4 B.
- Receiver: `cert_wanted_until: [u32; MAX_INTERFACES]`, which is 16 B with
  4 interfaces.

This is on every profile, about 20 B of RAM. The implementation PR measures
the flash it costs on the WL55 against `scripts/footprint-budget.toml`, the
board whose budget is tightest.

## 5. Correctness and security

### 5.1 It costs no more than lazy distribution off

A node that honours the ask sends, on that one interface, exactly what it
sends with lazy distribution off. That is the default and the configuration
every capacity number was measured under. So no sender, honest or attacker,
can push a node past its non-lazy airtime. Interfaces nobody asked on keep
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

An insider that fills the board's slots still keeps newcomers' keys out, so
the board cannot tag directed frames to them. It no longer keeps them out of
the board's routes: the board refuses, asks, and verifies their full adverts.
That is the full-certificate behaviour, which is what wf-mxdr asks for.

### 5.5 Edges

- **Every node is a board.** Every full cache asks and every node sends
  `Whole`. That is lazy distribution off, which is right for a mesh with no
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
   `CertWanted` on its next OGM. It stops 60 s after the last refusal.
2. A refusal that came through a relay (`relayed == true`), or through a
   `CertReply`, does not start the ask.
3. A node that verifies a directly heard OGM carrying `CertWanted` sends
   `Whole` on that interface, keeps the fingerprint on another interface, and
   goes back to the fingerprint after 5 × `i_max`.
4. A relayed copy carrying the record (link source ≠ `orig`) changes nothing.
   Neither does an OGM that fails to verify.
5. `stamp_prev_sender` drops the record (`libs/batman` wire test).
6. With lazy distribution off, the record is neither sent nor read.
7. The record is left out, not the OGM, when it does not fit the link's
   buffer.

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
- **Ask with `InTurn` rather than `Whole`.** That halves the rate the board
  verifies at, and it is the board's routes that are at stake. The
  implementation may measure both, but `Whole` is what full certificates do,
  and that is what removed the outages.

## 9. Decisions for Ben

1. **Record or no fix.** Recommend the record. The alternative is to document
   "lazy distribution off with any small board" and close wf-mxdr as won't-fix.
   That keeps the insider's route denial on every lazy mesh with a board.
2. **Unsigned, bounded by §5.1.** Recommend unsigned. Signing it breaks every
   older verifier while the board asks.
3. **Relays drop it (§4.4).** Recommend dropping it: one line in
   `libs/batman`, and it saves 4 B per relayed copy. The alternative leaves
   `libs/batman` untouched and pays those bytes.
4. **Windows: 60 s to ask, 5 × `i_max` to honour.** Recommend these, for the
   reasons in §4.2 and §4.3.

## 10. Key file map

- `libs/batman/src/wire.rs`: `TvlvType::CertWanted = 0x85`, and the drop in
  `stamp_prev_sender`.
- `libs/wayfinder/src/auth/mod.rs`: the two fields, `CERT_WANTED_HOLD`, and
  their initialisation in `with_capacities`.
- `libs/wayfinder/src/auth/pairwise.rs`: `admit_neighbor` (around line 791)
  reports a refusal or displacement with `relayed == false` to its caller.
- `libs/wayfinder/src/auth/ogm.rs`: `verify_ogm_heard` sets `cert_wanted_at`,
  `augment_ogm_lazy` (line 152) picks the form, and
  `augment_ogm_with_cert_record` makes room for the record.
- `libs/wayfinder/src/auth/set_hash.rs`: `note_neighbor_hash` (line 463) is
  the model for `note_cert_wanted`.
- `libs/wayfinder/src/lib.rs`: `authenticate_inbound` (line 2357) calls it.
