# 51 — A challenge nonce that never repeats across sessions

**Status:** Proposed; accepted for implementation by #425's merge, with
every §9 recommendation (Ben's §8 F question answered there: one draw per
boot). For wf-qnp6. Blocks design 36's implementation, whose responder epoch
needs the same per-session value (§6). Built in three steps, so no board
loses its proofs in between (§4.6): the core with the host and simulator
seeding it, then the boards (wf-0ovf), then fail-closed (wf-bw8g). The red-team
case landed ahead of the last two: it judges a node that seeds.

**Scope:** `libs/wayfinder-auth` (a `SessionEntropy` type and its `std`
constructor), `libs/wayfinder/src/auth/` (`proof.rs`, `renewal.rs`, `mod.rs`:
where the nonce PRF key and counter live), and `CentralRouter`'s
`seed_session`, `set_auth` and `drop_auth` (`libs/wayfinder/src/lib.rs`), which
hold the session while no credential is installed and carry it across a
reinstall or a revocation. Out of lane, one seeding call per shell that runs a
real node, and one 32-byte draw per board that has a TRNG (§4.4's table is the
complete list; §10 repeats it). **Not touched:** the wire (a nonce is 16 bytes
on the wire today and stays 16 bytes), the routing engine's proof schedule, the
directed trailer, the replay window, and `RouterAdapter::set_auth`
(`adapter.rs:1584`), which keeps building an unseeded `OgmAuth` and lets the
router seed it.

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

### 4.2 The session, and where it lives

The final types, in full. Both are moved, never copied: neither is `Clone`.

```rust
// libs/wayfinder/src/auth — the node's nonce session, independent of any
// credential. What outlives an `OgmAuth`.
pub struct NonceSession {
    entropy: SessionEntropy,
    counter: u64,   // the next counter to use; never goes back
}

// Inside `OgmAuth`, replacing `challenge_counter`:
nonces: Option<KeyedSession>,

struct KeyedSession {
    session: NonceSession,
    key: [u8; 32],  // frame_tag(X25519(own, own), 0, "wf-nonce-session-v1", entropy)
                    // ‖ frame_tag(X25519(own, own), 1, "wf-nonce-session-v1", entropy)
}

// Inside `CentralRouter`:
nonce_session: Option<NonceSession>,  // Some only while `self.auth` is None
```

`KeyedSession::key` is derived when a session is installed into an `OgmAuth`
and dropped when it leaves one, because it is a function of that `OgmAuth`'s
keypair and a `SetAuth` may rotate the seed. The session itself is the entropy
and the counter, which belong to the node.

`OgmAuth` gets two crate-private methods: `install_session(NonceSession)`
derives the key and stores both, and `take_session() -> Option<NonceSession>`
gives the session back without the key. `nonce_prf_key()` returns the
`KeyedSession` key, and both `issue_challenge` and `build_renewal_request`
take their counter from `session.counter`. The key keeps the property
`proof.rs:44-51` documents (only the holder of our secret can compute it) and
adds the session's randomness. `frame_tag` is the HMAC-based PRF the module
already uses for every nonce, so this is no new construction.

**The router's field.** `CentralRouter::nonce_session` holds the session
whenever no `OgmAuth` is installed, which is at startup before a credential is
restored, on a node that starts with none, and after a revocation drops one
(§4.3). It is `None` while `self.auth` is `Some`, so the session is in exactly
one place at a time. A new `#[cfg(test)]` `CentralRouter::assert_session_invariant`
checks that (the router has no `assert_invariants` today).

**Fail closed.** With `nonces == None`, `issue_challenge` and
`build_renewal_request` return `None` and count
`challenges_refused_unseeded`. `poll_challenge` already treats a `None` frame
as an attempt (`CentralRouter::poll_challenge` marks the neighbour challenged
before building the frame, `lib.rs:2782`), so the schedule is unchanged. A shell that
forgets to seed gets a node that proves no neighbour, which `require_proof`
makes visible at once as an empty route table, rather than a node that quietly
repeats nonces. With `require_proof` off, the counter is the only signal, so it
gets a `pub` accessor on `OgmAuth` like `renewal_requests_sent`
(`auth/renewal.rs:65`).

**Seeding twice.** `CentralRouter::seed_session` ignores a call when a session
is already held (in its field or in the installed `OgmAuth`), so no caller can
restart the counter under a new key mid-session. Its only callers are each
shell's startup path and tests, so a second call is a programming error in one
function, and it is not counted.

### 4.3 Moves: install, reinstall, revocation

The session moves at three points, all in `CentralRouter`:

- **`seed_session(entropy)`**: if an `OgmAuth` is installed and holds no
  session, install `NonceSession { entropy, counter: 0 }` into it; otherwise,
  if neither holds one, put it in `nonce_session`; otherwise ignore it (§4.2).
- **`set_auth(new)`**: take the session from the outgoing `OgmAuth`
  (`take_session`), or from `nonce_session` if there is none, and install it
  into `new`. If `new` already holds a session (only a test can build one that
  way, through `OgmAuth`'s crate-private API), `new` keeps its own and the
  carried one is dropped: its entropy is fresh, so its key is new and no nonce
  can repeat. The counter carries on, so even an unchanged key never repeats a
  counter.
- **`drop_auth()`** (`lib.rs:1395`, reached from `note_self_revoked` and
  `apply_self_revocation`): take the session from the `OgmAuth` it discards
  and put it back in `nonce_session`, beside the revocation generation it
  already keeps. Re-enrolment over `SetAuth` is the documented recovery from a
  revocation, and without this a re-enrolled node would prove no neighbour
  until it rebooted.

The boot order is: build the router, `seed_session`, then restore any stored
credential through `set_auth` (and `note_self_revoked` if a revocation was
persisted). Seeding before or after the restore gives the same state, by the
first rule, so a shell's order is not load-bearing.

### 4.4 Who seeds

Every shell that runs a real node calls `seed_session` once at startup, whether
or not auth is configured:

| Shell | Where | Entropy |
|---|---|---|
| host node | `bins/wayfinder-tap/src/main.rs`, after the router is built (beside `:1177`) | `SessionEntropy::from_os_rng()` |
| nRF52840 DK and dongle | `libs/wayfinder-nrf/src/node.rs`, after `Driver::init_with_capacities` (`:242`) | 32 bytes `identity::resolve` (`libs/wayfinder-nrf/src/identity.rs:164`) draws from `RNG` on every boot |
| ESP32, ESP32-S3, ESP32-C6 | each board's `main.rs`, after `init_with_capacities` | 32 bytes `identity::resolve` (`libs/wayfinder-esp/src/identity.rs:225`) draws from the SAR-ADC TRNG on every boot |
| STM32WL55 relay | `bins/wayfinder-wl55jc/src/main.rs`, in `build_node` | 32 bytes `identity::resolve` (`bins/wayfinder-wl55jc/src/identity.rs:69`) draws from `RNG` on every boot |
| simulator | `libs/wayfinder-py/src/driver.rs`, a `seed_session(bytes)` method on `PyDriver` | given by `sim/src/wayfinder_sim/scenario.py` `_build_driver`, derived from the run seed, the node name and the node's boot count (below) |

The embedded rows call `wayfinder_embedded_driver::Driver::seed_session`, a
one-line forward to the router. The WL55 is on the list because it does run
auth: it has no `OgmAuth` or `set_auth` of its own, but `restore_node`
(`main.rs:299`) calls the shared `Driver::restore`, which builds an `OgmAuth`
and installs it whenever the flash record holds a credential
(`libs/wayfinder-embedded-driver/src/lib.rs:916`). The STM32F411 has no RNG
and no stored credential, so it gets no session; if it ever runs auth, it
proves no neighbour, by the fail-closed rule.

**`RouterAdapter::set_auth` needs no change.** It keeps building an unseeded
`OgmAuth` (`adapter.rs:1584`) and calling `CentralRouter::set_auth`, which
installs the router's session into it (§4.3). The same holds for
`wayfinder-tick-driver`'s and every crate's test fixtures that call
`set_auth`: they need one `seed_session` call where a test challenges, and the
tick driver's own fixture (`libs/wayfinder-tick-driver/src/lib.rs:1006`) gets
one.

**Boards.** `identity::resolve` already draws the seed from the RNG on first
boot. It draws 32 more bytes on *every* boot and returns them beside the
identity, never storing them. Design 27 §4.1's rules apply as written: run the
TRNG's error checks, never derive this from the identity seed.

**The simulator** is deterministic per run seed on purpose, so it does not use
the OS RNG. `scenario.py` builds a fresh `PyDriver` on every boot
(`_build_driver`, called again from `_fail_node_proc` on recovery), and seeds it
with `sha256(f"{run_seed}:session:{node}:{boot}")`, where `boot` is the node's
boot count (`state.boot`, already bumped on every power-off). The boot count is
what makes a simulated reboot behave like a real one: without it, a rebooted
sim node would reuse its session and the red-team case in §7 would measure the
bug, not the fix. This needs no Cargo feature: `SessionEntropy::from_random_bytes`
is public and `no_std` because the boards need it, and `wayfinder-py` is its
own workspace, so nothing it enables can reach a node binary. The one line in
`scenario.py` is in the ml-engineer's lane and goes in the implementation PR
with a peer-review request.

### 4.5 How this fits design 27

Design 27 §4.1 needs an entropy source at the router for sender keys and key
ids, and has the same board plumbing in mind. `SessionEntropy` is the first,
smaller half of that: one draw at boot. Design 27's `Entropy` can be a DRBG
seeded from the same draw, or a second draw beside it. Nothing here constrains
that choice, and the board change (draw at every boot in `identity::resolve`,
pass it on) is the one 27 needs anyway.

### 4.6 Rollout

Fail-closed (§4.2) lands last. Until every shell in §4.4 seeds, an
unseeded `OgmAuth` keeps today's behaviour: the long-lived key and a counter
of its own. Landing fail-closed with the core would leave every board that
holds a credential proving no neighbour, so an empty route table, until the
board PR merged. The order is:

1. The core (`SessionEntropy`, the session and its moves), seeded by the
   host node and the simulator. Fixes wf-qnp6 on hosts and in the sim.
2. The boards (wf-0ovf): §4.4's draws and seeding calls.
3. Fail-closed, `challenges_refused_unseeded`, and §7's test 4 and
   integration pair (wf-bw8g). The red-team case needed only step 1 and landed
   before this. `CentralRouter::nonce_session_seeded`
   is the check that 2 is complete.

**The key is two `frame_tag`s.** `frame_tag` gives 16 bytes and the nonce
PRF takes a 32-byte key, so the session key is the tags at counters 0 and 1,
concatenated (`SessionEntropy::session_key`, with a vector computed outside
the crate pinned in its tests).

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
- **Across a revocation and re-enrolment within one boot:** `drop_auth` returns
  the session to the router and the next `set_auth` takes it back, counter
  intact (§4.3). The node challenges again as soon as it is re-enrolled, and
  no counter value is reused.
- **A replayed response from an earlier session:** its nonce is not the one
  outstanding, so `verify_frame_tag` fails (`proof.rs:177`), and the restart
  candidate is discarded unredeemed, as for any wrong nonce today.
- **A VM snapshot restored twice** repeats the session, as it does for design
  27's sender keys (27 §5.3). Same residual, same reason.
- **The sim** derives its sessions from the run seed, the node and the boot
  count (§4.4), so two boots of one node differ, as on hardware, and a run is
  reproducible. That derivation lives in the sim's Python, which no node
  binary links.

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

**An unseeded responder does not answer.** Until design 36 lands, a response
uses only the pairwise key and the challenger's nonce, so an unseeded node
answers as it does today. Once a response carries 36's epoch, a node with no
session has no epoch to put in it, and it drops the challenge and counts it
under the same `challenges_refused_unseeded`, rather than send a response with
a zero or missing epoch that a challenger would have to special-case. The
challenger sees a neighbour that never proves itself, which is the same
visible failure as the challenger-side rule in §4.2, for the same fault.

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
5. **Seeded twice:** a second `CentralRouter::seed_session` does not change the
   key or reset the counter: the next nonce after it is the one the first
   session would have issued.
6. `successive_challenges_to_one_neighbor_never_repeat_a_nonce` and the other
   existing proof tests stay green with a seeded fixture (`testutil::member`
   seeds from its `seed` argument).

Unit, `libs/wayfinder/src/lib.rs` (the router):

7. **Revoke, then re-enrol:** a seeded, authenticated router is revoked
   (`apply_self_revocation` through a revocation of its own certificate, and
   separately `note_self_revoked`), then given a new credential with
   `set_auth`. It issues challenges again, and the counter of its first
   challenge after re-enrolment is greater than that of its last one before.
8. **Where the session is:** across seed, set, drop and set again, the session
   is in exactly one of `nonce_session` and the installed `OgmAuth`
   (`assert_session_invariant`).
9. **Seed before or after restore:** `seed_session` then `set_auth`, and
   `set_auth` then `seed_session`, give the same first nonce.

Integration, `wayfinder-test`: a node restarted mid-run proves its neighbours
again with fresh nonces, and a node whose shell does not seed proves none.

Red team, `sim/scenarios/red_team.py`: a new case,
`attack_replayed_proof_after_restart`. Every primitive it needs exists today,
so no bean is filed for one:

- **Restart:** `Simulation.fail_node(node, at_s=…, recover_s=…)`
  (`scenario.py:804`). Recovery is a reboot: `_fail_node_proc` builds a fresh
  router through `_build_driver` with the node's stored `state.keypair`, so the
  rebooted node keeps its identity seed, which is what the attack needs. It is
  already used by `sim/tests/test_failure.py:52` and
  `sim/tests/test_insider.py:143`.
- **Recording:** `Simulation.wiretap(link, at=eve, on_hear=…)` records `hq`'s
  `NextHopResponse` frames and `field`'s challenges, and the callback keys each
  response by the nonce in the challenge it answers.
- **Replaying:** the same `on_hear` callback hears each new challenge from
  `field` and `Simulation.inject`s the recorded response filed under its nonce
  or, when there is none, the next unused recording, so that a wrong answer
  still reaches the proof check.
- **Making `field` hear `hq` directly:** `hq` is switched off for good when
  `field` loses power (this doc first proposed cutting only their link), so
  every later frame from `hq` is a recording. `eve` repeats the signed OGMs
  she captured, in order.

A node whose reboot repeats the nonce sequence credits `hq` as a proven next
hop, and routes to it, although it has no power. With a session per boot,
`field`'s nonces after the reboot are new, no recorded response matches, and
`hq` stays unproven. The case is **HELD** only with that assertion, per the
role's red-team rule. `test_a_recorded_proof_lands_when_a_reboot_repeats_its_nonces`
(`sim/tests/test_red_team.py`) is its control: with every boot given the same
session, the same attack reads GAP.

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
- **F. A fresh RNG draw for every challenge nonce**, instead of one draw per
  boot used as a key. Ben asked this on the PR. Rejected: it gives the same
  bound on repetition, a weaker one when the TRNG is bad, and costs more
  plumbing. In detail:
  - *Repetition.* A nonce is `CHALLENGE_NONCE_LEN` = `TAG_LEN` = 16 bytes
    (`auth/mod.rs:189`, `wayfinder-auth/src/pairwise.rs:16`), so both options
    are bounded by the 128-bit birthday bound over every nonce a node ever
    issues, about `n²/2¹²⁹`. With F, that comes from independent draws. With
    this design, it comes from `frame_tag`, a PRF truncated to 128 bits, over
    inputs that never repeat: the counter never repeats within a session, and
    the key differs across sessions unless two 256-bit draws collide
    (`s²/2²⁵⁷` for `s` boots). For a node that challenges 64 neighbours every
    10 s for 10 years, `n` ≈ 2³¹ and the bound is about 2⁻⁶⁷ for either
    option. That is the chance of *any* repeat, which is more than the attack
    needs: the repeat must also go to the same neighbour, and the attacker
    must have recorded the earlier answer.
  - *Predictability.* Both are unpredictable to anyone without the node's
    secret while the TRNG is sound. Prediction is not the threat here in
    any case: a challenge frame carries a directed trailer under the
    challenger's pairwise key and stays behind the replay window
    (`proof.rs:593-597`), so an outsider cannot make `A` answer a nonce of her
    choosing ahead of time.
  - *A weak, biased or stuck TRNG.* This is where they differ. Here the key is
    `frame_tag(X25519(own, own), 0, …, entropy)`. If the draw is constant, the
    node falls back to today's behaviour: nonces repeat across sessions, never
    within one, and stay unpredictable. With F, a stuck TRNG repeats nonces
    *within* a session too, and a biased one makes the repeats likelier. That
    is worse than `main`. F could avoid it only by mixing each draw into the
    same `X25519(own, own)` PRF with a counter, and that is this design plus a
    draw per nonce.
  - *What F costs.* An entropy source reachable from
    `OgmAuth::issue_challenge` at runtime, on every shell. That means a trait
    or `&mut` callback through `CentralRouter` and the `RouterOps` surface, the
    plumbing design 27 §4.1 proposes and §4.5 deliberately does not take yet.
    The boards would hold their RNG for the node's life instead of giving it
    up in `identity::resolve`. On the ESP boards that keeps `TrngSource` and
    `ADC1` claimed for good (`libs/wayfinder-esp/src/identity.rs`, whose module
    docs say the bare `Rng` is only pseudo-random without the ADC path). F
    also adds a runtime failure: a TRNG error flag mid-run (WL55, nRF) has to
    fail closed and stop proofs while the node is up, where this design checks
    the TRNG once, at boot. The sim needs a seeded generator per node in
    `wayfinder-py`, whose output then depends on the order of challenges. In
    practice, design 27 §4.1 itself has boards seed a ChaCha20 DRBG at boot
    rather than reading the TRNG per call. F on a board is therefore a DRBG
    seeded once per boot, which is this design with a different PRF.
  - *What F removes.* The `KeyedSession` key, and with it the `set_auth` and
    `drop_auth` moves (§4.3) if the source is passed into `issue_challenge` on
    each call rather than stored in `OgmAuth`. It does not remove the counter:
    `issued_seq` also orders eviction of the outstanding-challenge table
    (`proof.rs:110`), so a per-`OgmAuth` counter stays.
  - *Wait for design 27?* No. Design 27 is `Proposed` with no implementation
    scheduled, and this design blocks design 36, the fix for wf-121. When 27's
    `Entropy` lands, it can supply this design's `SessionEntropy` (§4.5). At
    that point the router could also pass it into `issue_challenge` and drop
    the moves. Keeping the `X25519(own, own)` mix would still be right, for the
    weak-TRNG reason above. That is a refactor for 27's PR, not a reason to
    hold this one.

## 9. Decisions for Ben

All four were accepted as recommended when #425 merged.

1. **Where the session enters.** **Recommendation:** on the router
   (`CentralRouter::seed_session`, one call per shell), moved into each
   installed `OgmAuth` by `set_auth` and back to the router by `drop_auth`,
   with fail-closed proofs when it is missing. The alternative is a required `SessionEntropy` argument on
   `OgmAuth::new`/`with_capacities` (§8 E), which the compiler enforces but
   which touches every test that builds one.
2. **Order against design 36.** **Recommendation:** this lands first, and
   design 36's implementation follows on top of it, because 36's epoch needs
   §4.2's key and 36's check is defeated by repeated nonces (§1.1, §6).
3. **The renewal nonce.** **Recommendation:** move it to the session key with
   the proof nonce, as §4.2 does, rather than leaving it on today's key. It
   costs nothing, and one key with one counter is simpler to reason about than
   two.
4. **One draw per boot, or one per nonce** (§8 F). **Recommendation:** one draw
   per boot, as designed. Both bound repetition at about `n²/2¹²⁹` for a
   16-byte nonce. With a stuck or biased TRNG, this design falls back to
   today's behaviour, while a per-nonce draw also repeats within a session.
   A per-nonce draw also needs a runtime entropy source threaded through the
   `no_std` router, and every board would hold its TRNG for the node's life.
   Design 27's `Entropy` can take over the draw later without changing the
   wire or this design's guarantees.

## 10. Key file map

- `libs/wayfinder-auth/src/` (a new `session.rs`): `SessionEntropy`.
- `libs/wayfinder/src/auth/mod.rs:939`, `:1058`: `challenge_counter` becomes
  `nonces: Option<KeyedSession>`; `NonceSession`, `install_session`,
  `take_session`; the `challenges_refused_unseeded` counter.
- `libs/wayfinder/src/auth/proof.rs:52`, `:90`: `nonce_prf_key` and
  `issue_challenge` read the session.
- `libs/wayfinder/src/auth/renewal.rs:137`: the renewal nonce reads it too.
- `libs/wayfinder/src/lib.rs`: the `nonce_session` field,
  `CentralRouter::seed_session`, and the moves in `set_auth` (`:1176`) and
  `drop_auth` (`:1395`). Outside `auth/` but in the router's credential plane.
- Out of lane, one seeding call or one draw each (§4.4's table):
  `bins/wayfinder-tap/src/main.rs`; `libs/wayfinder-embedded-driver`
  (`Driver::seed_session`, a forward); `libs/wayfinder-nrf/src/identity.rs` and
  `src/node.rs`; `libs/wayfinder-esp/src/identity.rs` and the three ESP boards'
  `main.rs`; `bins/wayfinder-wl55jc/src/identity.rs` and `src/main.rs`;
  `libs/wayfinder-py/src/driver.rs` (`PyDriver::seed_session`);
  `sim/src/wayfinder_sim/scenario.py` (`_build_driver`, ml lane);
  `libs/wayfinder-tick-driver/src/lib.rs:1006` (a test fixture).
- Not touched: `libs/wayfinder-server/src/adapter.rs` (§4.4).
- `sim/scenarios/red_team.py`: `attack_replayed_proof_after_restart`.
