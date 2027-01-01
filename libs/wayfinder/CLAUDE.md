# libs/wayfinder

Central router orchestration. `no_std`; the `std` feature enables `DynLinkT`.

## Types

- `CentralRouter` — wraps the BATMAN engine plus an ident table and a
  per-(neighbor, interface) link-quality table, and owns the observability
  counters/estimators.
- `LinkT` (`link.rs`) — the single mesh-interface trait the router/driver speaks
  to: a native `async fn` trait usable in a `no_std` executor by static
  dispatch. The `std` driver dynamic-dispatches over `DynLinkT` (a
  `dynosaur`-generated `dyn`-compatible wrapper, gated behind `std`). Yields a
  `Received` frame-with-metrics.
- `DEFAULT_BATMAN_ETHER_TYPE`: 0x4305; `MCAST_FANOUT`: 16.
- `handle_frame` / `handle_frame_with_metrics` — process a received `LinkFrame`,
  fold in metrics, return any outgoing frame.
- `poll` — drive periodic (Trickle-paced) OGM broadcasts.
- `handle_local` — wrap application/host data destined for a mesh node in a
  BATMAN unicast.
- `mcast_plan` / `mcast_targets` / `handle_local_mcast` — multicast egress.
  `mcast_plan` returns `McastPlan::Unicast` when 1..=`MCAST_FANOUT` listeners are
  known (else `Flood`); `mcast_targets` is a no-alloc borrowing iterator of those
  listeners; `handle_local_mcast` wraps a frame as a `BatmanPacketType::Mcast`
  packet to one listener. `set_local_mcast_groups` feeds locally-snooped
  memberships to the engine.
- `get_egress_interface` / `resolve_route` — choose the egress interface for a
  destination, the latter without mutating state. Between two links to one
  neighbour: still heard, then faster (`LinkT::speed`), then better signal; on
  an authenticated mesh, wherever the neighbour last proved itself (design 52).
- `auth/` (`OgmAuth`) — opt-in OGM authentication and the node's whole
  credential-control plane, kept in the router (not the engine) so the engine
  stays crypto-free. `augment_ogm` appends the originator's membership cert +
  Ed25519 signature TVLVs; `verify_ogm` gates an incoming OGM against the mesh
  trust anchor *before* it reaches the engine. Also caches neighbor keys for
  pairwise data-plane tags.

  **One type, one file per exchange**, each with its tests alongside:
  `mod.rs` (the struct, its capacities, the clock), `ogm.rs` (the OGM/keep-alive
  TVLV envelope), `pairwise.rs` (neighbour key cache, directed tags, fan-out
  signatures, replay counters), `revocation.rs`, `proof.rs` (next-hop
  challenge/response), `delivery.rs` (how much of the data sent to each
  neighbour arrived, which decides whether its proof is credited, design 36), `distribution.rs` (lazy cert fetch, design 01) and
  `renewal.rs` (membership renewal over the mesh, design 24). `testutil.rs`
  holds the fixtures they share.

  **`OgmAuth` builds its own frames, headers included.** Each exchange's
  emission and ingress live next to the state they read, and the router only
  lends a `Paths` view — `self_ident` plus the two next-hop questions (`paths.rs`,
  implemented for `BatmanEngine`). That is what keeps `CentralRouter` from
  growing a branch per control-plane packet type: `poll_renewal` and
  `send_renew_reply` are one-line delegations, and the four `DeliverLocal`
  arms (`CertReq`/`CertReply`/`RenewReq`/`RenewReply`) are one call each —
  `CertReq`'s wraps its result into an `RxOutcome`, the rest are bare. **Add a
  new exchange here, not in `lib.rs`.**

  The one deliberate exception is next-hop proof, where the *schedule* stays in
  the engine's per-neighbour proof table (`challenge_candidates`,
  `note_challenged`, `note_proven`) and only the frames are auth's — `auth` must
  never be able to install a route. `CentralRouter::poll_challenge` is where the
  two meet; `auth/proof.rs`'s header carries the argument.

  `OgmAuth<MAX_NEIGHBOR_KEYS, MAX_REVOKED, MAX_IN_FLIGHT_CERT_REQUESTS,
  MAX_PENDING_REPLIES>` is const-generic over its table sizes; all four default
  to the module constants of the same name. The neighbour cache dominates the
  footprint (`NeighborKeys` is 360 B, ×64 at `default` capacity), so a constrained
  node picks a smaller profile: `OgmAuth<8, 4, 2, 2>` is 5,744 bytes against the
  default profile's 32,984. (Measured, not estimated — `size_of` at each profile.
  `tiny_auth_profile_is_substantially_smaller` asserts only the *ratio*, so
  these absolute figures have nothing keeping them honest; re-measure rather
  than trust them if you are sizing a board.)

  **Capacity never reaches the wire** — a default-profile and a tiny-profile node
  interoperate unchanged; `profiles_do_not_change_the_wire_format` pins this.

  `new` lives in its own impl on the fully-defaulted type, *not* on the generic
  impl: a struct's default const parameters do not drive inference in expression
  position, so a generic `OgmAuth::new` would make every call site name its
  capacities (`E0284`). A profile-specific node calls `with_capacities` instead.
  Apply the same pattern to any future constructor here.
- `delivery.rs` / `tracked.rs` — tracking a node's own traffic end to end
  (design 46). `delivery.rs` is the two ledgers as plain state, with no packet
  and no key; `tracked.rs` is the router's half, which builds the packets and
  **checks their tags before a ledger sees them**. Both ledgers have a capacity
  of 0 unless the profile names one, and nothing is tracked until
  `set_boot_epoch`, which only `wayfinder-tap` calls. After that, `track_data` decides
  per link, so `handle_local` settles the link itself and names it in
  `LocalFrame::egress`; a shell must send the frame there, not look again. On an
  authenticated mesh each change of a delivery alarm is told to the engine
  (`note_failing`), which ranks that next hop last for that destination, and
  again after each OGM, since a path can age out while its verdict stands
  (`docs/design/implemented/71-route-around-failing-hops.md`).
- `router_ops.rs` (`RouterOps`, `RouterAuthOps`, `OgmAuthOps`) —
  `CentralRouter`'s **driver surface with the thirteen capacities erased**, so
  code that merely *drives* a router writes `R: RouterOps` instead of
  re-declaring thirteen const arguments and re-applying them to the router type.
  Implemented once, blanket, for every profile.

  `RouterAuthOps` is a **sibling** carrying the four credential verbs
  (`poll_challenge`/`next_challenge_after`, `poll_renewal`/`next_renewal_after`)
  — nothing on it is a routing decision, so a shell that drives frames but no
  credentials is not handed them. Put the next control-plane exchange there, or
  better, behind one of these rather than on `RouterOps`.

  Reach for it in any new generic function that takes a router. Before it,
  `wayfinder-embedded-driver`'s `dispatch` named fifteen generic parameters to
  express four real ones; its `Driver` struct named fourteen.

  Three things worth knowing:

  - **`INTERFACES` is deliberately *not* erased**, exposed as an associated
    const. It is part of the contract with a driver — holding more links than
    the router can schedule leaves the node silently mute on the surplus link
    (`configure_interface_ogm` no-ops past the bound), so
    `wayfinder-embedded-driver` asserts `N <= R::INTERFACES` at compile time.
  - **Auth is reached through the `Auth` associated type**, bounded by
    `OgmAuthOps`, because `OgmAuth` is itself const-generic over four more
    capacities. `dyn` is not an option — `revoked_macs` returns an
    `impl Iterator` and there is no allocator here to box one.
  - **Scope is the driver surface, not everything.** The read-only
    observability accessors the management API projects are *not* on the trait:
    `wayfinder-server`'s `RouterAdapter` already projects those onto
    `WayfinderDataProvider`, and duplicating ~25 of them here would create a
    second near-copy to keep in step. `RouterAdapter` (and the one
    concrete-`CentralRouter` impl in `wayfinder-embedded-driver` that feeds it)
    therefore still spell the capacities out.
- `ping.rs` (`PingSession`) — the node's single reachability-probe session, the
  mesh's `ping`. **The node owns the session, not the client**: probes are paced
  on the node's own timer and round trips measured against its own clock, so
  interposing a management round trip between "send" and the reading that dates
  it would measure the management link as much as the mesh — and an nRF52840
  pings over exactly the same code a Linux gateway does. A client holds only a
  *handle* (`session_seq`), presented on every status read; a node runs one
  session at a time and a new one replaces it, so without the handle a client
  whose session had been displaced would silently report somebody else's round
  trips. Fixed-size (~350 B on every profile): a 16-row ring bounds the
  *display*, while the aggregates are folded as probes resolve, so loss and
  min/avg/max/mdev stay exact however long a session runs.

  `CentralRouter::start_ping` / `poll_ping` / `next_ping_after` /
  `ping_session` / `cancel_ping` are the surface; `poll_ping` emits **at most one probe per
  call, paced from `now`**, deliberately unlike `poll`/`poll_challenge` whose
  callers loop — a shell that slept through three intervals must not wake to a
  burst, which would time the burst rather than the path. A driver that sleeps
  must fold `next_ping_after` into the same `min` as its OGM and keep-alive
  deadlines. Probes ride the `tx_data`/`rx_data` gates in **both** directions:
  a probe exists to prove the data path, so on a link that carries no data it
  proves nothing, and gating one direction only would have a node answering
  probes on a link it will not carry data over.

  `cancel_ping` is handle-guarded like `ping_session`, and more sharply: without
  the check a client polling a session that had already been displaced would
  stop *somebody else's* run on its way out. It keeps the statistics rather than
  discarding them — as `ping(8)` prints its summary on Ctrl+C, since the probes
  that completed are the answer the operator was waiting for and the airtime is
  spent either way — and it must both pull `requested` down to what was emitted
  *and* resolve every outstanding probe. Missing either leaves the session
  undead: still `active`, still polled, still reporting a deadline a driver will
  wake on. Because the node owns the session, **a client that merely exits
  leaves it running**; `wayfinderctl ping` cancels on Ctrl+C and the TUI binds
  `c` for it.
- `reflood.rs` — the random wait before this node answers another node's OGM,
  by re-flood or `OgmEcho`. Every neighbour hears an OGM at the same instant, so
  answering at once collides at its originator, which then never learns that it
  is heard (wf-qbii). Up to 4 ms, 40 ms or 2 s by `LinkSpeed`, and at most a
  quarter of `i_min`. Off until a shell calls `pace_refloods`, which promises to
  call `poll_reflood` and to fold `next_reflood_after` into its sleep; an answer
  that finds the queue full leaves at once and counts in `refloods_unheld`. See
  `docs/design/implemented/61-random-wait-before-answering-an-ogm.md`.
- `config.rs` — per-link Trickle bounds (`i_min_ms`/`i_max_ms`) so a fast LAN
  link and a slow LoRa link back off on different schedules.
- Observability: `RateEstimator` throughput EWMAs, `TableOccupancy` gauges —
  served identically on embedded and host deployments. See the Metrics guidance
  in the root `CLAUDE.md` and the `add-metric` skill.

## Protocol multiplexing

`CentralRouter` demuxes by protocol field (`handle_frame_with_metrics` in
`src/lib.rs`). That function holds only what every protocol shares; the BATMAN
family continues in `handle_batman_frame`, which runs the receive gates,
`authenticate_inbound`, the engine, and then one method per thing the engine's
verdict asks for:

- `0x4305` (`DEFAULT_BATMAN_ETHER_TYPE`) — routes to the BATMAN engine.
- `0x88B5` — reserved for experimental protocols.
- Other values are dropped.

## Adding a new routing protocol

1. Implement the `MeshRoutingEngine` trait (from `libs/interfaces`) in a new
   library.
2. Add a protocol constant (EtherType) to identify your protocol.
3. Update the `CentralRouter::handle_frame_with_metrics` match statement to
   handle it.
4. Create wire-format packet structs with `zerocopy` derives.

## Fuzzing

`fuzz/` is a `cargo-fuzz` project, kept as its own independent Cargo
workspace (standard cargo-fuzz layout) rather than a member of the root
workspace, so its `libfuzzer-sys`/nightly-only dependencies never touch the
main build. Run from inside `libs/wayfinder/fuzz/`:

```bash
cargo fuzz run verify_ogm corpus/verify_ogm seeds/verify_ogm
```

The first directory is libFuzzer's mutable working corpus (create it once
with `mkdir -p corpus/verify_ogm`; everything under `corpus/` is gitignored,
ephemeral, and safe to delete). The second, `seeds/verify_ogm/`, is a
**tracked**, read-only seed directory — libFuzzer only reads from directories
after the first, so a curated valid input there survives forever without
being polluted by the fuzzer's own finds. `seeds/verify_ogm/seed_valid_ogm`
is one fully valid, real-signed OGM (built once via the existing
`member`/`bare_ogm` fixtures in `src/auth/testutil.rs` plus the real
`OgmAuth::augment_ogm`, then copied out); it roughly doubles code coverage
over an empty-corpus run, since
mutations near a structurally valid cert/signature reach much deeper into
`verify_ogm` than random bytes ever will on their own.

- `verify_ogm` — fuzzes `OgmAuth::verify_ogm`, the gate an incoming OGM must
  clear before it reaches the routing engine (TVLV scan → cert parse → trust-
  anchor + signature verification). The harness builds a real `Authority`
  once (lazily, `std::sync::OnceLock`) to get a valid trust anchor, but
  constructs a fresh `OgmAuth` per input so a crash stays reproducible from
  the input alone, independent of fuzzing history.
- `proof_response` — fuzzes the next-hop proof's two remote inputs,
  `OgmAuth::answer_challenge` and `OgmAuth::verify_challenge_response`, and
  asserts that only the genuine answer proves the neighbour. No seed corpus: it
  patches a genuine response itself.
- `fit_relayed_ogm` — fuzzes `fit_relayed_ogm`, which shortens a relayed OGM
  for a small link, over raw bytes and over a patched genuine OGM. The result
  must fit, keep what was signed, and be untouched when it is refused. No seed
  corpus, as above.
- `cert_exchange` — fuzzes the certificate exchange's two remote inputs,
  `OgmAuth::verify_cert_request` and `OgmAuth::ingest_cert_reply`, and asserts
  that only the genuine request or reply is accepted. No seed corpus, as above.
- `renewal` — the same for the mesh renewal exchange:
  `OgmAuth::verify_renewal_request`, `OgmAuth::handle_renew_req` and
  `OgmAuth::ingest_renew_reply`. No seed corpus, as above.
- To add another target: `cargo fuzz add <name>` from `fuzz/`, then add a
  `seeds/<name>/` directory if a valid-structured seed would meaningfully
  help (it isn't required to get started).
