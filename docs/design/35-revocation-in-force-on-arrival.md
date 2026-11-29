# 35. A revocation is in force from arrival, not from its `not_before`

**Status:** Proposed. Answers #147. Waiting on Ben's choice in §6; once that
is made, the change is one PR in `libs/wayfinder-auth`.

**Scope:** `libs/wayfinder-auth/src/revoke.rs` (`cancels`, `cancels_cert_for`,
`cancels_under` and their doc comments). Through those functions the change
reaches the router's enforcement set (`libs/wayfinder/src/auth/revocation.rs`),
the management gate (`libs/wayfinder-server/src/transport.rs`, `authorize`) and
`wayfinder-tap`'s boot check of a stored self-revocation, with no edit to any
of them. **Not touched:** the wire format, `verify_revocation`, the issuance
cut-off (`names_cert`), the host driver's clock (`AuthClock`), and the pending
self-revocation latch (`take_self_revoked`, design 16 §5.3).

## 1. Problem

A record is in force only inside its window. Under `Clocked::At(t)`,
`RevocationRecord::cancels_under` requires `not_before <= t < not_after`, and
`cancels`/`cancels_cert_for` apply the same window to a plain `now_unix`.

A host reports `At` for any plausible reading. It does not wait for NTP, and
`AuthClock::Host` (`libs/wayfinder-driver/src/driver.rs`) explains why: many
hosts that are in fact synchronised read as unsynchronised. So a host whose
clock is behind the instant of a revocation does not enforce it until the
clock catches up. The revoked member is accepted in that time.

The same window decides three things:

| Where | What a clock that is behind lets through |
|---|---|
| Router (`OgmAuth::is_revoked`) | the revoked member's OGMs, directed frames, proofs and certificate fetches. Measured in #147: at `At(40)` a record with `not_before = 50` is not enforced. At `At(100)` or `AtLeast(40)` it is. |
| Management gate (`transport.rs`, `authorize`) | a revoked session certificate on the management API, judged at `At(system clock)`. Found from the code while writing this doc; not reported in #147. |
| `wayfinder-tap` boot (`main.rs`, stored self-revocation) | the node's own stored revocation reads as "no longer cancels this certificate", so the node re-admits itself. |

The attacker needs a host whose clock is behind the CA's clock at the moment
of revocation, and that is still at or after the revoked certificate's own
`not_before` (otherwise the certificate is refused as not yet valid anyway).
A host that boots before NTP reaches it is the ordinary case. **Not measured:**
how far behind real hosts boot.

## 2. Why the lower bound exists, and what it buys

`verify_revocation` deliberately accepts a record whose `not_before` has not
arrived: "a valid statement about the future … enforce it when the time comes"
(`revoke.rs`). So the lower bound of the window is meant to support a
**scheduled revocation**: "this member's access ends at T".

Nothing mints one. The CA signs revocations in two places in
`libs/wayfinder-server/src/authority.rs`: `MeshAuthority::revoke` (a node) and
`revoke_sessions` (an account's sessions). Both stamp
`not_before = now_unix()`. No CLI path signs one. Design 16 said a scheduled
revocation, "if it is ever wanted, becomes an explicit second constructor",
and none exists. `Authority::revoke` still takes `not_before`, but outside
tests those two paths are its only callers.

So the only record a node ever sees with `not_before` ahead of its clock is
one where **the node's clock is behind the CA's**. The lower bound then does
not schedule anything. It only measures how far the reader's clock is behind,
and opens a gap of that size.

A scheduled end of access has another tool already: a certificate's own
`not_after`.

## 3. Options

- **A. Accept it as a stated limit** in design 03 and design 20: NTP closes
  the window. No code. Three doors stay open for as long as a host's clock
  is behind.
- **B. Judge revocations as a floor while the host cannot vouch for its
  clock** (#147's recommendation). The host driver passes its NTP verdict to
  the router, and the router judges records as it does under `AtLeast`.
  Certificate windows are not changed. This needs a new input in
  `RouterOps`/`OgmAuth` and in the driver (both outside this lane). It misses
  the management gate unless that gate learns the verdict too, and it misses
  the tap's boot check. And it depends on the very NTP verdict that
  `AuthClock::Host` calls unreliable: a synchronised host that reads as
  unsynchronised is judged as a floor, and an unsynchronised one that reads as
  synchronised keeps the gap.
- **C. Drop the lower bound everywhere: a held record is in force from the
  moment it is held until it is provably expired.** One function in
  `wayfinder-auth`. It needs no clock verdict, so it does not care whether NTP
  reached the host. The cost is the scheduled revocation of §2, which nothing
  mints.

## 4. Design (option C)

The enforcement question loses its lower bound and becomes the same on every
posture: the record names the certificate, and the record is not provably
expired.

```rust
// revoke.rs
pub fn cancels_under(&self, cert: &VerifiedCert, now: Clocked) -> bool {
    self.names_cert(&cert.mac.0, cert.not_before)
        && !now.proves_reached(self.not_after.get())
}

pub fn cancels_cert_for(&self, node_mac: &[u8; 6], cert_not_before: u64, now_unix: u64) -> bool {
    self.names_cert(node_mac, cert_not_before) && now_unix < self.not_after.get()
}
// `cancels` keeps calling `cancels_cert_for`.
```

`Clocked::At(t).proves_reached(x)` is `t >= x`, so under `At` this is
`t < not_after`, and under `AtLeast`/`Unknown` it is what those arms already
do. The `match` on the posture goes away.

What does not change:

- **The issuance cut-off.** `names_cert` still compares the certificate's
  `not_before` with the record's. A certificate issued after the revocation
  instant is a re-admission, and no clock reading changes that. This is the
  bound that stops an over-long window from refusing anyone except the
  certificate the record was aimed at (`cancels_under`'s own argument).
- **The upper bound.** A record is dropped once the posture proves it
  expired, as now. `verify_revocation` and `prune_expired` already work that
  way.
- **The pending self-revocation.** `take_self_revoked` keeps its own
  `not_before > now` check (design 16 §5.3). It exists so that a node does not
  go inert while its peers still route through it. Under C its peers enforce
  the record as soon as they hold it, so going inert early would no longer
  make a black hole. But a node that stays up while its peers refuse it costs
  nothing, so this doc leaves that latch alone. It may change in its own
  slice.

### 4.1 What an attacker can and cannot do afterwards

- **Can no longer:** ride a host's late clock past a revocation, on the mesh
  or on the management API, or make a revoked host re-admit itself by booting
  with its clock behind.
- **Still can:** use any node that has not heard the record (design 03
  §3.4–§3.7, unchanged), and use the time before a record arrives.
- **New exposure:** none for an attacker. Records are root-signed, so only
  the CA can make one. A CA whose clock runs ahead now makes its revocations
  take effect on arrival, not at the CA's future instant. That is what the CA
  meant ("now").

### 4.2 Doc comments that must change

`verify_revocation`'s paragraph on a not-yet-effective record, the
`cancels_under` table, the `cancels` summary, and `RevocationRecord`'s
`not_before` doc. Each should say that `not_before` is the issuance cut-off
and the instant the CA signed the record, and no longer the start of
enforcement.

## 5. Tests (red first)

In `libs/wayfinder-auth/src/revoke.rs`:

1. `cancels_under` at `At(t)` with `t < not_before`: **true**. This is #147's
   repro moved down to the primitive. Today it is false.
2. `cancels` and `cancels_cert_for` with `now_unix < not_before`: **true**.
3. At `t >= not_after`, under `At` and `AtLeast`: **false**, as now.
4. A certificate issued after the record's `not_before` is not cancelled at
   any `t` or posture, as now. This pins that the cut-off survives.

Above the primitive, one test per door, so that a later caller that respells
the window is caught:

5. `libs/wayfinder/src/auth/revocation.rs`: a router at `At(40)` refuses a
   signed OGM from a member revoked with `not_before = 50` (#147's throwaway
   test, kept).
6. `libs/wayfinder-server/src/transport.rs`: `authorize` with
   `ctx.now_unix = 40` refuses a session certificate revoked with
   `not_before = 50`.
7. Existing design 16 tests for the pending self-revocation keep passing
   unchanged. That is the evidence that the latch did not move.

The `wayfinder-tap` boot check needs no test of its own. It calls
`cancels_cert_for`, which test 2 covers.

## 6. Decision for Ben

Choose A, B or C. **Recommendation: C.** It closes all three doors in one
place, in this lane, and needs no clock verdict that §3 shows is unreliable.
The only thing it gives up is scheduling a revocation for later, which
nothing in the repo can do. If that is wanted one day, a certificate with a
shorter `not_after` does the same job without reopening this gap.

If C is accepted, the implementing PR also notes in design 03 §3.1.2 ("The
clock posture") that a stored record is enforced from restore under every
posture.

## 7. Key file map

- `libs/wayfinder-auth/src/revoke.rs`: `cancels`, `cancels_cert_for`,
  `cancels_under`, `verify_revocation`'s doc comment; tests 1–4.
- `libs/wayfinder/src/auth/revocation.rs`: test 5 only (no code change).
- `libs/wayfinder-server/src/transport.rs`: test 6 only (no code change).
- `bins/wayfinder-tap/src/main.rs`: the stored self-revocation check. No
  change; it inherits the fix.
- `docs/design/03-revocation-durability.md` §3.1.2: one sentence.
