# 51 — A challenge nonce that never repeats across sessions

**Status:** Proposed. For wf-qnp6 (filed with this doc). Blocks design 36's
implementation, whose responder epoch needs the same per-session value (§6).

**Scope:** `libs/wayfinder-auth` (a `SessionEntropy` type and its `std`
constructor), `libs/wayfinder/src/auth/` (`proof.rs`, `renewal.rs`, `mod.rs`:
where the nonce PRF key and counter live), and `CentralRouter::set_auth`
(`libs/wayfinder/src/lib.rs`), which carries the session across a credential
reinstall. Out of lane, one call each: the four places that build an `OgmAuth`
for a real node (`bins/wayfinder-tap/src/main.rs:1177`,
`libs/wayfinder-server/src/adapter.rs:1584`,
`libs/wayfinder-embedded-driver/src/lib.rs:916`,
`libs/wayfinder-py/src/driver.rs:189`), plus the boards' `identity::resolve`,
which already owns the RNG (`libs/wayfinder-nrf/src/identity.rs:164`,
`libs/wayfinder-esp/src/identity.rs:225`). **Not touched:** the wire (a nonce
is 16 bytes on the wire today and stays 16 bytes), the routing engine's proof
schedule, the directed trailer, and the replay window.

## 1. Motivation

A next-hop challenge nonce is a PRF of a key and a counter
(`auth/proof.rs:90-92`):

```
nonce = frame_tag(nonce_prf_key, challenge_counter, "wf-nexthop-nonce-v1", neighbour_mac)
nonce_prf_key = X25519(own secret, own public)        // proof.rs:52
```

Both inputs are the same in every session. The key is a function of the
identity seed, which is persisted on purpose. The counter starts at 0 whenever
an `OgmAuth` is built (`auth/mod.rs:1058`), which is at every boot and at every
`SetAuth` (`adapter.rs:1584` builds a new one). So the challenger's `k`-th
challenge to a neighbour carries the same nonce in every session.

This was checked on `main` (`ec0a2e0`) with a unit test against the existing
fixtures: `b` challenges `a`, records `a`'s answer, is rebuilt from the same seed
(a restart), and challenges `a` again. The second nonce equals the first, and
`verify_challenge_response` accepts the recorded answer. The test is the first
commit of the implementation PR (§7, test 1).

The proof's argument rests on the nonce never repeating: "a captured response
is worthless against the next challenge (the nonce is fresh and this node chose
it ...)" (`auth/pairwise.rs:258-261`), and the test
`successive_challenges_to_one_neighbor_never_repeat_a_nonce` checks only one
session. Design 24 noticed the restart for the *renewal* nonce, which draws
from the same counter, and accepted it there because a repeated renewal nonce
is harmless (`auth/renewal.rs:131-136`). For the next-hop proof it is not
harmless.

### 1.1 What an attacker gets

The attacker holds no credential. She listens near the challenger `B` and
records each `NextHopResponse` frame from neighbour `A`, keyed by the nonce in
the challenge it answers. Both are in clear. Whenever `B` restarts, or an
operator reinstalls its credential, `B` replays the same nonce sequence. When a
challenge to `A` carries a nonce already in her dictionary, she sends the
recorded response, and `B` credits `A` as a proven next hop.

- **The directed trailer does not stop it.** The response's trailer was tagged
  under the same pairwise key, which has not changed. After a restart `B` holds
  no replay high-water for `A`, so the counter is accepted. Even with one, a
  counter behind the high-water is held as a restart candidate while a
  challenge is outstanding (`auth/pairwise.rs:305-313`), and the matching nonce
  then *rewinds* `B`'s replay guard for `A` to the recorded counter
  (`proof.rs:218`).
- **She needs no radio near `A` at that time.** Today's wormhole (wf-121)
  needs a live tunnel. This needs a recording and a way to make `B` hear `A`'s
  OGM directly, for example by repeating it from a small radio near `B`. `B`
  then routes to `A` through her, and she drops the data.
- **It defeats design 36.** Design 36 makes a proof response carry the
  responder's delivery count under the tag. A dictionary of responses from an
  earlier session carries an earlier session's honest counts. Replayed in
  order, they pass the delivery check while she blackholes.
- **The rewind is a second gap.** A rewound replay guard admits `A`'s recorded
  directed frames again, inside the window the rewind opened.

Coverage grows with every session she watches: each restart of `B` walks the
same `(counter, neighbour)` pairs, and the topology decides which counter
values land on `A`. A static mesh repeats the same order, so one recorded
session is often enough.

## 2. Goals and non-goals

**Goal:** no two sessions of a node, across restarts and credential
reinstalls, ever issue the same challenge nonce, with a probability of failure
an attacker cannot raise.

**Non-goals:**

- *Persisting a counter.* Design 27 tried a persisted boot counter in its
  revision 2 and removed it in revision 3 (`27-link-layer-encryption.md` §4.4):
  it needs an append-only store on every board, and the review found crash
  windows in it. A restored backup or a copied volume repeats it too.
- *Making the nonce unpredictable to the responder.* It already is, since the
  key is secret. The flaw is repetition, not prediction.
- *The renewal nonce's own safety.* It is harmless (design 24 §5.3), but it
  draws from the same counter and key, so it moves with them (§4.3).

## 3. Threat model

As design 36 §3: no credential, radios where she likes, can record, drop,
delay and replay any frame, cannot forge a pairwise tag or a signature. Added
here: she can wait for, or cause, a restart of the challenger (a power cut, a
crash, a firmware update) and she can record across sessions.

After this change, a recorded response answers a nonce that will never be
issued again, in any session, unless two 256-bit draws from the node's entropy
source collide.

## 4. Design

### 4.1 `SessionEntropy`

A new type in `wayfinder-auth`, `no_std`:

```rust
/// 32 bytes drawn from a hardware or OS random source once per boot.
pub struct SessionEntropy([u8; 32]);

impl SessionEntropy {
    /// From bytes the caller drew from a true random source.
    pub fn from_random_bytes(bytes: [u8; 32]) -> Self;
    /// From the OS RNG. `std` only.
    #[cfg(feature = "std")]
    pub fn from_os_rng() -> Self;
}
```

No `Default`, no `Clone`, no `Debug` that prints the bytes. It is not secret
in the sense a key is (the derived key below is), but nothing needs to see it.

### 4.2 The nonce key and counter, per session

`OgmAuth` gains one field in place of `challenge_counter`:

```rust
struct NonceSession {
    key: [u8; 32],   // frame_tag(X25519(own, own), 0, "wf-nonce-session-v1", entropy)
    counter: u64,
}
nonces: Option<NonceSession>,
```

`nonce_prf_key()` returns `nonces.key`, and both `issue_challenge` and
`build_renewal_request` take their counter from `nonces.counter`. The key keeps
the property `proof.rs:44-51` documents (only the holder of our secret can
compute it) and adds the session's randomness. `frame_tag` is the HMAC-based
PRF the module already uses for every nonce, so this is no new construction.

**Fail closed.** With `nonces == None`, `issue_challenge` and
`build_renewal_request` return `None` and count
`challenges_refused_unseeded`. `poll_challenge` already treats a `None` frame
as an attempt (`CentralRouter::poll_challenge` marks the neighbour challenged
before building the frame, `lib.rs:2782`), so the schedule is unchanged. A shell that
forgets to seed gets a node that proves no neighbour, which `require_proof`
makes visible at once as an empty route table, rather than a node that quietly
repeats nonces.

`OgmAuth::seed_session(&mut self, SessionEntropy)` installs it. Calling it a
second time on the same `OgmAuth` is ignored and counted, so a bug that seeds
twice cannot restart the counter under a new key mid-session. (A new key would
in fact be safe; refusing keeps the invariant simple to state and test.)

### 4.3 A credential reinstall continues the session

`SetAuth` builds a new `OgmAuth` (`adapter.rs:1584`), and on a board the
adapter has no RNG to draw from. So the session belongs to the node, not to the
credential: `CentralRouter::set_auth(new)` moves the outgoing `OgmAuth`'s
session into `new` when `new` has none. That needs the entropy and the counter,
not the derived key, because a `SetAuth` may rotate the seed and the key is a
function of it. So `NonceSession` keeps the entropy too, and re-derives the key
when it moves to an `OgmAuth` with a different keypair. The counter carries on
from where it was, so even an unchanged key never repeats a counter.

The first install is the one that needs a seed. Each shell seeds the `OgmAuth`
it installs at startup:

| Shell | Where | Entropy |
|---|---|---|
| host node | `bins/wayfinder-tap/src/main.rs:1177` | `SessionEntropy::from_os_rng()` |
| first `SetAuth` on any node with none installed | `adapter.rs:1584` | the router's held session (below) |
| board restore | `libs/wayfinder-embedded-driver/src/lib.rs:916` | 32 bytes `identity::resolve` draws from the board's TRNG beside the seed |
| simulator | `libs/wayfinder-py/src/driver.rs:189` | derived from the run's seed and the node index, behind a `sim-entropy` feature that `wayfinder-tap` and the boards never enable |

A node can start with no credential and be given one over `SetAuth` later, so
there may be no outgoing `OgmAuth` to take a session from. To cover that,
`CentralRouter` holds the session itself when no auth is installed:
`CentralRouter::seed_session(SessionEntropy)`, called once by every shell at
startup whether or not auth is configured, and `set_auth` hands it to the
first `OgmAuth`. With this, `OgmAuth::seed_session` is only called by tests
and by `CentralRouter`. The four rows above become one call per shell, on the
router.

**Boards.** `identity::resolve` already draws the seed from the RNG on first
boot (nRF `RNG`, ESP32 SAR-ADC TRNG, WL55 `RNG`). It draws 32 more bytes on
*every* boot and returns them beside the identity. Design 27 §4.1's rules apply
as written: run the TRNG's error checks, never derive this from the identity
seed. A board with no RNG (the STM32F411) has no auth today and gets no
session; if it ever runs auth, it proves no neighbour, by the fail-closed rule.

### 4.4 How this fits design 27

Design 27 §4.1 needs an entropy source at the router for sender keys and key
ids, and has the same board plumbing in mind. `SessionEntropy` is the first,
smaller half of that: one draw at boot. Design 27's `Entropy` can be a DRBG
seeded from the same draw, or a second draw beside it. Nothing here constrains
that choice, and the board change (draw at every boot in `identity::resolve`,
pass it on) is the one 27 needs anyway.

## 5. Correctness

- **Across restarts:** each boot draws a fresh 256-bit value, so the session
  key differs, and with it every nonce. Two sessions repeat a nonce only if two
  draws collide.
- **Across `SetAuth` within one boot:** the session moves with the router
  (§4.3), and the counter carries on, so no counter value is reused under the
  same key.
- **A seed rotation by `SetAuth`:** the key is re-derived from the new keypair
  and the same entropy; the counter carries on. A nonce under the new key and
  one under the old key coincide with negligible probability.
- **A replayed response from an earlier session:** its nonce is not the one
  outstanding, so `verify_frame_tag` fails (`proof.rs:177`), and the restart
  candidate is discarded unredeemed, as for any wrong nonce today.
- **A VM snapshot restored twice** repeats the session, as it does for design
  27's sender keys (27 §5.3). Same residual, same reason.
- **The sim** is deterministic per seed on purpose. The feature that allows a
  derived session is never enabled in a node binary; a test in `wayfinder-tap`
  checks that the feature is off in its build.

## 6. Design 36

Design 36 §4.3 needs a responder epoch that changes whenever the responder's
ledger row starts again, "random, drawn when this row is created". The router
has no randomness today, so 36 cannot be built as written. With this design,
the epoch is a PRF of the session key and a row-creation counter:

```
epoch = first 4 bytes of frame_tag(nonces.key, row_seq, "wf-delivery-epoch-v1", challenger_mac)
```

That is new per session and per row, which is all 36 asks. 36's
implementation PR records this in its §4.3. It also has to follow this
design, not precede it: with nonces that repeat, a recorded response from an
earlier session carries honest delivery counts and passes 36's check
(§1.1).

## 7. Tests (red first)

Unit, `auth/proof.rs`:

1. **Restart:** challenge, answer, rebuild the challenger from the same seed
   with a new session, challenge again: the nonces differ, and the recorded
   answer is refused. (Red on `main`: the nonces are equal and the answer is
   accepted.)
2. **Reinstall:** the same through `CentralRouter::set_auth` with a new
   `OgmAuth` for the same seed: the counter continues, no nonce repeats over
   1,000 challenges spanning the reinstall.
3. **Seed rotation:** `set_auth` with a different keypair carries the session
   and re-derives the key.
4. **Unseeded:** `issue_challenge` and `build_renewal_request` return `None`
   and count `challenges_refused_unseeded`; `poll_challenge` still advances the
   schedule.
5. **Seeded twice:** the second `seed_session` is ignored and counted.
6. `successive_challenges_to_one_neighbor_never_repeat_a_nonce` and the other
   existing proof tests stay green with a seeded fixture (`testutil::member`
   seeds from its `seed` argument).

Integration, `wayfinder-test`: a node restarted mid-run proves its neighbours
again with fresh nonces, and a node whose shell does not seed proves none.

Red team, `sim/scenarios/red_team.py`: a new case,
`attack_replayed_proof_after_restart`. Record `hq`'s responses at `field`,
restart `field`, repeat `hq`'s OGM near `field`, replay the dictionary. On
`main`, `field` moves its route to `hq` through the attacker. After the change,
no recorded response is accepted and the route stays. This needs one new
primitive from the ml lane, a node restart mid-scenario if the sim does not
have one; the implementation PR files the bean for it if so.

## 8. Alternatives considered

- **A. Persist the counter.** Rejected for design 27's reasons (§2), and it
  would still repeat on a restored backup.
- **B. Mix in the wall clock.** Hosts have one, boards mostly do not
  (`Clocked::Unknown`). It would fix the host and leave the boards, which are
  the nodes most likely to lose power.
- **C. Mix in the monotonic time of the challenge.** Millisecond jitter is a
  few bits per challenge, and a node that boots the same way each time issues
  its first challenges at nearly the same instants. Not a randomness source.
- **D. Have the responder contribute freshness.** The flaw is on the
  challenger's side: it must not accept an old answer. Anything the responder
  adds is replayed with the answer.
- **E. A constructor argument on `OgmAuth::new`** rather than a router-held
  session. The compiler would find every call site, but the `SetAuth` path
  would still need the router to carry the session (§4.3), and about 50 test
  call sites would change for no gain. §9.1 offers it anyway.

## 9. Decisions for Ben

1. **Where the session enters.** **Recommendation:** on the router
   (`CentralRouter::seed_session`, one call per shell), moved into each
   installed `OgmAuth` by `set_auth`, with fail-closed proofs when it is
   missing. The alternative is a required `SessionEntropy` argument on
   `OgmAuth::new`/`with_capacities` (§8 E), which the compiler enforces but
   which touches every test that builds one.
2. **Order against design 36.** **Recommendation:** this lands first, and
   design 36's implementation follows on top of it, because 36's epoch needs
   §4.2's key and 36's check is defeated by repeated nonces (§1.1, §6).
3. **The renewal nonce.** **Recommendation:** move it to the session key with
   the proof nonce, as §4.2 does, rather than leaving it on today's key. It
   costs nothing, and one key with one counter is simpler to reason about than
   two.

## 10. Key file map

- `libs/wayfinder-auth/src/` (a new `session.rs`): `SessionEntropy`.
- `libs/wayfinder/src/auth/mod.rs:939`, `:1058`: `challenge_counter` becomes
  `nonces: Option<NonceSession>`; `seed_session`; the
  `challenges_refused_unseeded` counter.
- `libs/wayfinder/src/auth/proof.rs:52`, `:90`: `nonce_prf_key` and
  `issue_challenge` read the session.
- `libs/wayfinder/src/auth/renewal.rs:137`: the renewal nonce reads it too.
- `libs/wayfinder/src/lib.rs`: `CentralRouter::seed_session`, and `set_auth`
  moving the session (out of the auth module but in the router's credential
  plane).
- Out of lane, one call each: `bins/wayfinder-tap/src/main.rs`,
  `libs/wayfinder-embedded-driver` (boot), `libs/wayfinder-nrf/src/identity.rs`,
  `libs/wayfinder-esp/src/identity.rs`, `bins/wayfinder-wl55jc/src/identity.rs`,
  `libs/wayfinder-py/src/driver.rs`, `libs/wayfinder-tick-driver` (its test
  fixtures).
- `sim/scenarios/red_team.py`: `attack_replayed_proof_after_restart`.
