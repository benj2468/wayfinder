# CLAUDE.md

Guidance for Claude Code when working in this repository.

> **Context note.** This root file holds only always-true rules and an
> orientation map. Deep, area-specific detail lives in per-crate `CLAUDE.md`
> files that load on demand when you work in that crate (see the map below).
> Procedures live in skills — reach for `tdd`, `mr`, `mr-review`, `add-metric`
> when the task matches.

## Project Overview

A research project implementing BATMAN-adv (Better Approach To Mobile Adhoc
Networking) mesh routing for embedded systems and multi-radio edge links (LoRa,
IEEE 802.15.4). It's a Cargo workspace of `no_std`-friendly core libraries,
host-side driver/server/tooling crates, and a runnable node.

The core routing engine is `#![no_std]` and heap-free (`heapless`), so the
*same* routing code runs on a bare-metal MCU and on a Linux gateway. Host
concerns (tokio event loop, sockets, TAP bridging, the management API server,
TUI/CLI clients) live in separate `std` crates layered on top.

## Building and Testing

```bash
cargo build                       # whole workspace (add --release for optimized)
cargo build -p batman             # a single package
cargo nextest run --workspace            # all tests
cargo nextest run -p wayfinder           # one package
cargo nextest run test_ogm_forwarding    # one test by name
cargo nextest run -- --nocapture         # with output visible
```

Run binaries:

```bash
cargo run -p wayfinder-tap -- --config <config.yaml>  # a mesh node (TAP + UDP links + mgmt API)
cargo run -p wayfinder-tui -- <addr>                  # terminal dashboard vs a node's mgmt API
cargo run -p wayfinder-ctl -- <subcommand>            # CLI mgmt client / offline cert tooling
```

**Formatting:** run `nix fmt` (the repo's `treefmt` config, Rust and everything
else) before committing; the pre-commit hook also runs it. Prefer it over
`cargo fmt`.

**Benchmarks** live in `libs/wayfinder-bench` — one crate holding the packet-path
measurements for every layer, rather than a `benches/` directory in each of the
four crates they measure (which would put `criterion`/`divan` in four `no_std`
crates' dev-dependency graphs):

```bash
just bench                  # every timing suite (minutes)
just bench-save main        # snapshot a baseline before a change
just bench-against main     # re-run and compare against it
just bench-cmp main after   # side-by-side table (needs critcmp)
just bench-alloc            # the allocation gate — fast, deterministic
just bench-smoke            # run each bench once; checks fixtures still converge
```

Two rules about them, both easy to get wrong:

- **Wall-clock benchmarks are never a CI gate.** A shared runner varies by
  more than most real regressions, so a threshold there fires constantly or
  catches nothing. The `bench` job only runs on a manual `workflow_dispatch`
  (the `bench` input) and uploads criterion's HTML report as the `criterion`
  artifact; comparing baselines locally is the real workflow. `test-alloc-gate`
  is the one benchmark-derived job that fails on every run, because an
  *allocation count* is deterministic where a timing is not.
- **A benchmark's fixture must assert the state it claims to measure.** Every path
  worth timing is reachable only from a converged router, and an unconverged one
  does not error — it takes the no-route drop path and reports a number that
  looks plausible and is roughly an order of magnitude too fast. `WarmRouter::
  assert_route_to` exists for this, and the OGM cadence a fixture feeds is
  load-bearing: BATMAN learns each path's expected interval from the gaps between
  sightings, so tightly-spaced setup OGMs teach it a millisecond-scale interval
  and the route ages out before the measurement starts.

**Disk space:** this repo spans multiple independent Cargo workspaces (root,
`libs/wayfinder-py`, each embedded board, each `libs/*/fuzz`), each with its
own `target/` directory that a plain `cargo clean` in the root won't touch. If
a build fails with "No space left on device", run `just clean` — it cleans
every workspace's `target/` in one shot, not just the root's. A full debug
build of the root workspace plus both `wayfinder-web` halves needs ~11 GB;
it stays that small only because dependencies and `wayfinder-web` keep line
tables rather than full debuginfo (`[profile.dev.package."*"]` in the root
`Cargo.toml`). Without that it outgrew 18 GB.

The `libs/wayfinder-shark` Wireshark dissector is tested with pytest
(`libs/wayfinder-shark/tests/`), which drives `tshark` against the Lua
dissector — outside the Cargo test harness.

**Crates outside the root workspace don't run under a root `cargo
nextest run --workspace`/`nextest run --workspace`** — each needs its own
invocation from its own directory:

- `libs/wayfinder-py` — a separate `[workspace]` (needs a linkable libpython;
  must not leak into the main host build). Host-testable: `cd libs/wayfinder-py
  && cargo nextest run`. Wired into CI's `test-python` job, alongside pytest.
- `bins/wayfinder-nrf52840`, `bins/wayfinder-nrf52840-boot`,
  `bins/wayfinder-nrf52840-dongle`, `bins/wayfinder-stm32f411`,
  `bins/wayfinder-wl55jc`, `bins/wayfinder-esp32`, `bins/wayfinder-esp32s3`,
  `bins/wayfinder-esp32c6` — separate `[workspace]`s, `no_std`/`no_main` firmware binaries with `test =
  false`; a host test harness can't link against them at all.
  `wayfinder-wl55jc` has a second reason to stay out: it carries the repo's only
  `defmt` dependency (non-optional in `lora-phy`, answered with a no-op
  `global_logger`), and a host test binary has no `global_logger` to link
  against. Their logic is exercised indirectly through the `libs/*` crates they
  wire together (tested in the root workspace) plus CI's `build-embedded` job
  (cross-compile + clippy for the real target). Behaviour beyond that needs
  hardware-in-the-loop: `libs/wayfinder-hil` (`just hil`) drives a real board
  over its management API, `#[ignore]`d so it compiles everywhere and runs only
  where boards are attached — see `docs/design/21-hardware-in-the-loop-tests.md`.
  The two Xtensa boards, `bins/wayfinder-esp32` and `bins/wayfinder-esp32s3`,
  are the exception to "CI cross-compiles it": their targets build only on
  Espressif's rustc fork, which the devShell gets from `just esp-toolchain`
  (out of band, into `$HOME`, ~2 GB). So they are absent from
  `build-embedded`, from `just ci` and from CI, and have their own
  `build-esp32`/`-esp32s3` (and `clippy-`, `stack-budget-`) recipes — a change
  that touches them, or `libs/wayfinder-esp`, is checked by running those for
  *both* Xtensa boards. Nix does build them (`nix/esp-toolchain` packages the same
  fork release; `.#firmware-esp32`, `.#firmware-esp32s3`, and the HIL
  archive's `firmware-hil`) — and so `main`'s `nix flake check` builds both
  images on x86_64 through `checks.hil-archive-runs`. A PR's CI does not, so
  a change to `nix/esp-toolchain` is checked by building `firmware-esp32s3`
  for both `aarch64-linux` and `x86_64-linux` before merge. The RISC-V
  `bins/wayfinder-esp32c6` is *not* an exception: its target is upstream, so it
  sits in CI's `build-embedded` and `build-stack-budget`, and in `just ci`'s
  build and clippy, like a Cortex-M board.

  But not every board-only property needs a board. Anything
  decidable from the linked image is gatable without a board, and
  `build-stack-budget` (`just stack-budget`) is the one that exists: it reads
  each board's ELF and fails if a task's poll frame reserves more of the stack
  than `memory.x` can spare. That class of bug is invisible here otherwise — it
  reproduces identically in `--release`, draws no clippy diagnostic, and the
  types involved are board-only, so nothing in the host suite can even name
  them. Reach for the same trick before concluding a firmware property needs
  hardware.

  The same job measures each image's footprint (`scripts/footprint.py`:
  flash, statics, heap), and the `footprint` job after it fails a board over
  its budget in `scripts/footprint-budget.toml`. The report is uploaded as the
  `footprint` artifact on every run, which is the record a commit is compared against:
  a PR's job summary shows its change against `main`, and `just
  footprint-diff` compares any two reports. Compare CI's numbers only with
  CI's: dependencies' panic locations embed `$CARGO_HOME`. The checkout's own
  path is remapped away by every image build (`_remap` in the `justfile`, a
  kilobyte or more of flash), and `footprint.py measure` refuses an image that still
  names it, which is what a bare `cargo build --release` in a board's
  directory produces.
- `libs/wayfinder-nrf` — the nRF board-support crate the two nRF firmwares
  share. Not a root-workspace member (it depends on `nrf-softdevice`, which
  only links for a real embedded target) — a root-level `exclude`, pulled in by
  path from each board. It *is* a member of `bins/wayfinder-nrf52840`'s
  workspace (`package.workspace` names it), because clippy lints only workspace
  members: as a bare path dependency its `[lints.clippy]` was never evaluated.
  So `just clippy-nrf52840` lints it, and `build-embedded` covers it through
  both boards that consume it.
- `libs/wayfinder-esp` — the same arrangement for the Espressif boards: a
  root-level `exclude` (`esp-hal` builds only with a chip feature, for an ESP
  target), a member of `bins/wayfinder-esp32c6`'s workspace so
  `just clippy-esp32c6` — and so CI's `build-embedded` — lints it, and pulled
  in by path from the Xtensa boards. The C6 owns it because it is the one ESP
  CI can build; under the S3 it was linted only by hand.
- `libs/*/fuzz` (`wayfinder`, `batman`, `wayfinder-auth`, `ieee802154`,
  `lora-link`, `espnow-link`, `blue`, `rylr998`) —
  `cargo-fuzz` targets, not unit tests; run explicitly with `cargo fuzz run`,
  not part of any `nextest` invocation.

**`bins/wayfinder-web` is a workspace member but is still missed by a plain
workspace build or test run**, for a different reason: its `default` feature set
is empty on purpose (so `cargo build --workspace` compiles a stub instead of
failing), and its tests sit behind the `mock-node` feature. It needs its own
invocations, which CI's `build-web` job runs:

```bash
cargo build -p wayfinder-web --features ssr
cargo build -p wayfinder-web --features hydrate --target wasm32-unknown-unknown
cargo nextest run -p wayfinder-web --features mock-node
cargo leptos build            # both halves, the way it actually ships
```

## Developing on macOS

The host crates, the web dashboard and the whole test suite build and run on an
Apple-silicon Mac; the devShell (`nix develop` / direnv) is the same one. Four
things differ, and each is already handled — this section is so the *reasons*
aren't rediscovered:

- **BlueZ and `AF_PACKET` are Linux kernel interfaces with no macOS analog.**
  `bluer` won't even compile off Linux, so `libs/blue`'s BlueZ backend is
  target-gated (the portable `BleLink` core still builds and tests), as are
  `wayfinder-driver`'s raw-L2 carriers. Their *constructors* exist everywhere
  and fail with a stated reason, so a config naming a `ble` or `RawL2` link is
  a startup error rather than a compile error. Keep that shape when adding a
  Linux-only carrier: gate the implementation, not the seam.
- **`nrf-ieee802154` cannot be host-compiled here at all** — `nrf-pac` places
  its interrupt vector table with an ELF section name Mach-O can't express — so
  the `justfile` drops it from root-workspace commands on macOS
  (`host_workspace_excludes`). Its real coverage is the cross-compile in
  `just build-loose-drivers`, which works on every host.
- **One test is `ignore`d off Linux**: the per-source rate-limit test needs a
  second loopback address (`127.0.0.2`), which only Linux gives `lo` by
  default. Its doc comment has the `ifconfig lo0 alias` line to run it anyway.
- **The docker sim needs Linux binaries**, and a macOS `cargo build` produces
  Mach-O. `just sim-binaries` builds them in a container into
  `target/sim-linux/`, which `containers/sim.Dockerfile` puts first on the
  node's `PATH`. See `scripts/topology.py`'s module docstring.

One environment quirk, fixed in `flake.nix`'s devShell rather than per-command:
fenix's darwin `rust-lld` has an unusable rpath for `libLLVM.dylib`, which
breaks *only* `wasm32-unknown-unknown` links (host builds use Apple's `cc`) —
i.e. `bins/wayfinder-web`'s hydration half. The shell exports
`DYLD_FALLBACK_LIBRARY_PATH` to compensate; a `cargo build --target
wasm32-unknown-unknown` outside the devShell will still fail.

## Always-on rules

### Model selection

Match the model to the phase of work:

- **Planning / design** — use **Opus** (`claude-opus-4-8`). Architecture,
  decomposing a task, weighing trade-offs, drafting an implementation plan.
- **Coding / implementation** — use **Sonnet** (`claude-sonnet-5`). Writing the
  code once the plan is settled: the fast, high-volume phase.
- **Reviewing** — use **Opus** again. Second-opinion diff review (`mr-review`),
  security-sensitive changes, judging whether a design holds up.

Switch with `/model` (or hand a phase to a sub-agent with the matching `model`).
The rule of thumb: Opus opens and closes a task (plan, then review); Sonnet does
the build in between.

### Documentation

Every public API **must have documentation**.

- **Rust** — every `pub` item (function, struct, trait, enum, field, associated
  type, constant) needs a `///` doc comment explaining what it does and any
  invariants/constraints. Trait methods are documented on the trait definition;
  impls may add notes but don't replace trait-level docs.
- **Protobuf** — every message, field, `oneof`, enum, and enum value in
  `libs/wayfinder-protos/protos/` needs a `//` comment. The `buf lint`
  `COMMENTS` rule enforces this; run `buf lint` from `libs/wayfinder-protos/`.

Good doc comments explain the *why* and non-obvious constraints (valid ranges,
encoding formats, error conditions). They don't restate the name.

### Test-first development

This project is developed **test-first**: write the failing test that specifies
the desired API/outcome, confirm it's red, then implement the minimum to make it
green, then refactor. Do not pair an implementation diff with its failing test
in the same change unless explicitly asked — the failing test is its own
reviewable checkpoint. All non-trivial logic needs unit tests in a `#[cfg(test)]`
module (data-structure invariants, protocol state machines, edge cases:
empty/single/at-capacity). **Invoke the `tdd` skill** before writing
implementation code — it carries the workflow and this repo's test conventions
(`u8` for generic containers, a `mac(n)` helper for concrete `Mac` tests,
`assert_invariants()` for stateful structures).

### Logging

Logging is via [`tracing`] — never `log`, `println!`, or `eprintln!`. Pick the
level by **who the record is for**, not by how interesting it felt:

- **`error!`** — a failure an operator must act on, originating in *this* node
  (invalid config, violated invariant, permanently lost resource). Not reachable
  by arbitrary peer input; not once-per-hot-loop-iteration. A handled-and-retried
  I/O error is `warn!`, not `error!`.
- **`warn!`** — unexpected but handled, worth operator attention (capacity
  eviction, security-relevant drop, a torn-down errored stream). Never reachable
  by arbitrary remote input on a hot path.
- **`info!`** — lifecycle/topology events an observer wants (startup, listeners
  bound, auth enabled, node discovered/revoked). Not per-frame, never a payload,
  never a secret. If it can repeat per packet, it isn't `info!`.
- **`debug!`** — developer-facing state transitions (config dump, connection
  open/close, route-table/auth-state changes, evictions). Off in normal
  operation.
- **`trace!`** — per-frame/packet flow; the bulk of the logs. Two hard rules:
  (1) **never log payload bytes** — no `pretty_hex` of a frame, no `{:?}` of a
  struct embedding a payload slice; log metadata only (src, dst, protocol,
  lengths, seqno, TTL). (2) **Always structured fields** with a short static
  message — `trace!(?src, ?dst, payload_len = n, "rx frame")`. Drops use a
  `"drop: <reason>"` message, except that a module's field-free drops may
  share one `#[cold]` helper logging `trace!(reason, "drop")`, because each
  callsite costs a board about 230 B of flash (design 37 §5.2;
  `batman::engine::trace_drop`).

Carry shared per-frame context in a span (`trace_span!("handle_frame", ?src, …)`)
rather than repeating it. Import a module's macros and call them bare; don't mix
bare and fully-qualified `tracing::` calls in one file. Parse failures of
remotely-supplied frames are `trace!`, not `warn!` — a malformed packet must not
flood the logs.

**Logs are readable over the management API.** `libs/wayfinder-log` installs the
subscribers on every target and feeds two things, *each now a Cargo feature the
leaf binary chooses*: a text sink (`sink-rtt` over a debug probe,
`sink-esp-println` over a UART, or none) and a bounded record ring (`ring`) that
`GetLogs` serves. The STM32F411 and the STM32WL55 relay take the ring off —
nothing can read it there — and the ESP32 takes the sink off, since its one byte stream carries the
management API. **Features are additive, so this choice belongs to the binary**:
naming one on a shared dependency puts it back on every board downstream, which
is exactly how the STM32's saving was silently undone once already. That
ring is how a node with no debug probe attached — an nRF52840 dongle, or any
board whose cable is out — has observable logs at all. `SetLogLevel` changes the
runtime filter across *every* sink at once; its grammar is a `RUST_LOG` subset
(`info,batman=trace`), with prefixes matching at module boundaries so
`wayfinder=trace` does not sweep in every `wayfinder_*` crate.

Two rules follow, and both are the kind that fail silently:

- **Never set a `max_level_*` Cargo feature** on `log` or `tracing`, anywhere in
  the workspace. Those compile records out, so no runtime filter can bring them
  back and `SetLogLevel trace` becomes a lie.
- **A `Subscriber`/`Layer` here must override `register_callsite` to return
  `Interest::sometimes()`.** The default caches an always/never verdict per
  callsite forever, which freezes every already-hit log line at its startup
  verbosity — the busiest lines being exactly the ones that freeze first.

[`tracing`]: https://docs.rs/tracing

### Metrics are first-class

A mesh node sits underneath applications that can't otherwise see the network
they run on. Surfacing the router's internal state is how an app *infers what the
mesh is doing* and adapts. For every feature ask "could an operator or an app on
top of the mesh want to observe this?" Two invariants when adding one:

- **State lives in `CentralRouter` (the `no_std` core), never only in the
  driver** — an embedded node has no `wayfinder-driver`/tokio loop, so a
  driver-only metric wouldn't exist on hardware. The driver may *feed* the router
  (e.g. `record_tx`), but counters/estimators and their accessors belong to the
  router.
- **Prefer bounded here-and-now signals over unbounded totals** — a time-decayed
  EWMA *rate* (`RateEstimator`) or a current-vs-capacity gauge (`TableOccupancy`)
  over a monotonic count, evaluated at request time.

**Invoke the `add-metric` skill** to wire one end to end (proto → service →
`RouterAdapter` → client → TUI Metrics tab → smoke test).

### Nodes are reached over RPC, never through their filesystem

A node may be an nRF52840 with no filesystem at all, so **host tooling must
never provision a node by writing files it expects that node to read.** Every
interaction with a node goes through the management API.

Files are fine on the *operator's* side of that line — the CLI runs on a Linux
box, so reading an input (`csr install --cert`) or writing an artifact to carry
elsewhere (`csr request --out-request`) is exactly right. What is forbidden is
the other direction: resolving a node's configured
`seed_path`/`cert_path`/`trust_anchor_path` and writing there, or minting state
on disk and assuming the node picks it up on its next restart. `wayfinderctl
cert install` did the former and was deleted for it — `csr install` replaces it
with `SetAuth` over the wire, which works against a board and a host alike.

The same rule runs in the read direction: to learn what a node holds, ask the
node. `--cert-from <addr>` fetches the membership certificate a node is running
under over `GetOwnCert` and presents *that* as the client credential, instead of
going looking for a `cert_path` on its disk or making the operator mint a second
copy through `csr request`/`csr submit`. The node it reads from is pinned to the
public half of `--identity`, since a certificate is useful only to the holder of
the key it names.

The rule extends to state a node *owns* on its own disk, not only to state it
reads. `wayfinderctl provider user` administered a provider's accounts by
editing its `ca-state.json`, and was rewritten as pure RPC for it (design 15):
a provider loads that snapshot once at startup and rewrites it whole on every
write, so a host-side editor does not merge with those writes — whichever wrote
last won the entire file, silently discarding either the operator's change or
the provider's issued-certificate log. **A file with one owning process has one
writer**, and reaching it from beside that process is the same mistake as
reaching a node's filesystem from off-box.

What that leaves is the bootstrap objection — the first account cannot be
created *by* an account — and its answer is the credential the operator is
already standing next to: the node's own identity seed authenticates at the
self-key tier, which is admitted to every request. Whoever has a shell on the
provider host can therefore do anything an admin can, over the wire, without an
account existing.

The test to apply: *would this command still work against a node with no
filesystem?* If not, the state it produces belongs in an RPC.

### Pull requests

Ships through GitHub pull requests (`github.com/benj2468/wayfinder`), not
direct pushes to `main`. The **PR title must follow Conventional Commits**
(`type(scope): summary`, lowercase imperative summary ≤100 chars) — the
`lint-pr-title` CI job runs commitlint on the PR title. **Invoke the `mr`
skill** to run the checks, draft the title/description, and create it with
`gh`; **`mr-review`** for the second-opinion review a complex PR needs.

**Keep PR descriptions concise.** A short Summary plus what changed and why is
usually enough — most PRs don't need every section of the description
template filled in. Reach for the fuller template (key design decisions,
deferred/follow-ups, detailed testing notes) only when the change is complex
or risky enough that a reviewer would actually need it.

### Work tracking: beans, not GitHub issues

The backlog lives in the repo as [beans](https://github.com/hmans/beans): one
Markdown file per item in `.beans/` (finished ones in `.beans/archive/`),
configured by `.beans.yml`, driven by the `beans` CLI in the devShell
(`beans prime` prints its full usage guide). It moves with the code: a branch
carries the beans it files and finishes, and review sees both together.

- **Find work:** `beans list --ready` (unblocked, not started); `beans show <id>`.
- **File work:** `beans create "<conventional-commit title>" -t <bug|feature|task|epic>
  -p <critical|high|normal|low> --tag area::<area> -d "…"`. Tags keep the old
  label vocabulary (`area::*`, `effort::*`, `type::security`, `agent::<role>`);
  a `needs-design` item is status `draft`.
- **Finish work:** the PR that completes a bean sets it `completed` and appends a
  `## Summary of Changes`, in the same PR; say `Completes <id>` in the
  description. A partial PR says `Part of <id>`.
- **Old numbers:** every GitHub issue up to the migration (2026-12-15) kept its
  number, so issue #105 is `wf-105`; new beans get random `wf-xxxx` IDs. The
  issues themselves were deleted from GitHub, so for an issue number in an older
  commit or doc, read the bean. A `#N` may also be a PR, and PRs stay on GitHub.

GitHub Issues is no longer where work is tracked; don't file new issues there.

## Architecture map

The workspace splits into the `no_std` routing core, radio drivers, host-side
(`std`/tokio) crates, and runnable binaries. Crates marked → have a per-crate
`CLAUDE.md` with the deep detail.

**Core routing (`no_std`)**
- **libs/interfaces** → core abstractions: `Mac`, `LinkFrame`, `RoutingAction`,
  the `MeshRoutingEngine`/`MeshIdentifier` traits, `LinkMetrics`.
- **libs/batman** → BATMAN-adv engine: OGM/unicast/broadcast/mcast logic, TVLVs,
  the `Trickle` emission timer, originator/membership tables.
- **libs/wayfinder** → `CentralRouter` orchestration: protocol demux, `LinkT`,
  multicast egress, `OgmAuth`, per-link Trickle config, observability.

**Radio drivers (`no_std`)** — each → has a driver-authoring guide:
- **libs/rylr998** — REYAX RYLR998/498 LoRa AT-command driver + `LinkT`.
- **libs/ieee802154** → hardware-agnostic 802.15.4 framing plus fragmentation,
  keyed on the MAC header's short source address.
- **libs/at86rf233** — SPI driver for the AT86RF233 transceiver.
- **libs/nrf-ieee802154** — `LinkT` adapter for the nRF52840 built-in radio.
- **libs/blue** → `LinkT` adapters for connectionless BLE advertising
  broadcast, in two interoperating backends sharing one wire format:
  `NrfBleLink` (nRF52840 via `nrf-softdevice`, `no_std` — mutually exclusive
  with `nrf-ieee802154` at the RADIO peripheral) and `StdBleLink` (a Linux
  host via BlueZ/`bluer`, used by `bins/wayfinder-tap`).
- **libs/lora-link** → hardware-agnostic framing and fragmentation for a
  **raw LoRa PHY** — a radio that hands over a payload and nothing else, which
  is what an on-die SX126x is. Owns a wire format because of that: unlike the
  RYLR998 module `rylr998` drives, a raw PHY supplies no sender address, no
  network filtering and no addressed send. Framing, plus `ChannelLink`: the
  chip-free half of a `LinkT` that awaits only channels to the board's radio
  task, so its cancel-safety is a host test rather than a claim. **Not interoperable with
  `rylr998`**, deliberately.
- **libs/espnow-link** — the chip-free half of the ESP32s' ESP-NOW link
  (design 38): the on-air format, the unicast peer table and the `LinkT`, over
  an `EspNowRadio` trait `libs/wayfinder-esp` implements on `esp-radio`. One
  ESP-NOW **v2** frame carries one mesh frame, so nothing fragments. Unicast
  needs the station's radio address to be the node's mesh `Mac`.
- **libs/wayfinder-link-utils** — shared small-MTU fragmentation/reassembly
  for `LinkT` drivers whose medium caps payload well below
  `MAX_LINK_FRAME_LEN` (used by `rylr998`, `blue`, `ieee802154`, `lora-link`),
  plus the frame assembly and fragment cutting (`Framing`) the 802.15.4 and
  raw-LoRa formats share. A rule about what a valid fragment is goes here, so
  every medium gets it.

**Identity & management API**
- **libs/wayfinder-auth** → crypto identity/membership. A mesh is optionally
  segregated by a per-mesh trust anchor (root key); a node belongs iff it holds a
  `MembershipCert` signed by that root (Ed25519 pubkey ↔ MAC ↔ mesh). `no_std`
  core does verification + X25519 agreement; the `std`-gated `Authority` is the
  CA. Payloads are never encrypted — authenticity + segregation only.
- **libs/wayfinder-protos** → management API protobuf (`prost`, package
  `wayfinder.v1alpha`); `service.rs` defines `WayfinderDataProvider`. `rpc.rs`
  holds the **RPC declaration table**: every request kind declared once with the
  owner that answers it, its audit class, the access tiers that may invoke it,
  and the rate-limit bucket it spends — `rpc_table!` generates the five
  classifiers those used to be spread across. Adding a request kind means one
  proto field and one table entry; a kind missing from either does not compile.
  `buf lint` runs here; the `serde` feature is used by the CLI.
- **libs/wayfinder-server** → the mgmt-API server: `RouterAdapter`/`RouterView`
  (`no_std`+`alloc`, project a borrowed `CentralRouter` onto the `RouterWrites`
  and `RouterReads` halves), the `std` authenticated TLS-over-TCP transport
  (`bind_tcp_server`/`serve_tls_server` + `QueryTx`/`QueryRx`), `RouterHandle`
  (the shared read lock a management *read* is served through, on the
  connection's own task rather than on the driver loop), the `embedded`
  framing/`serve` loop, and `authority.rs` (the CA in provider mode; embedded
  nodes never link this).
- **libs/wayfinder-tls-mgmt** — the shared mgmt-TLS bridge between the mesh
  Ed25519 identity and rustls **raw public keys** (RFC 7250, no X.509):
  `certified_key_from_seed`, `verify_raw_key_signature`. Depended on by both
  `wayfinder-server` and `wayfinder-client` so neither has to depend on the
  other.
- **libs/wayfinder-client** — reusable API client: the same prost envelope with
  4-byte BE length-delimited framing, over authenticated TLS (`connect_tls`) or
  a serial port (`connect_serial`, for an embedded node's mgmt port). Shared by
  TUI and CLI.
- **libs/wayfinder-storage** — the durable-store abstraction both the host CA
  and the embedded node persist through. `DurableStore` is one guarantee —
  replace a blob so a reader never sees a torn old/new mix, even across a crash
  mid-write — over media with different atomicity primitives: a `std`
  `FileStore` (atomic `rename`) and a `flash` `FlashStore` (A/B two-page
  ping-pong). `Persisted` owns the mutate → persist → roll-back-on-failure
  ordering, so callers never write ad-hoc `persist()` calls. Blob *contents*
  (encoding, versioning, migration) stay the caller's concern.
- **libs/wayfinder-log** — the logging plumbing every target shares: the runtime
  `RUST_LOG`-style filter, the bounded record ring behind `GetLogs`, and the line
  formatter. Two facades on top — `bare.rs` for `target_os = "none"`, and a
  `tracing-subscriber` layer stack (`subscriber` feature) for a host node. The
  bare facade's **text sink is a feature, not a `cfg`** (`sink-rtt` for the
  Cortex-M boards' debug probe, `sink-esp-println` for the ESP32's UART, or
  neither): `cfg(target_os = "none")` stopped discriminating the moment there
  were two bare-metal targets with different transports. The `ring` feature is
  separately optional, for a board with no management API to serve `GetLogs`
  to.
- **libs/wayfinder-alarm** — the node's alarm board: the bounded set of
  conditions it currently believes are wrong. Where a log record is one line
  about one moment, an alarm is a latched `(kind, subject)` condition with a
  first/last window and a coalesced count, so it survives the burst that caused
  it. Two layers: `AlarmBoard` is plain owned state with an explicit `now_ms`
  (all the coalescing/eviction/staleness logic, deterministic on a virtual
  clock), and `SharedBoard` adds the lock, the shared uptime clock, and the log
  mirroring. Raised ambiently via `alarm!` against a process-global board — with
  a host-only `with_board` scope, because the simulator runs many nodes in one
  process. Two rules it exists to keep: raising the same condition again
  coalesces rather than adding a row (an alarm system must not become the flood
  it reports), and a full board admits something worse but is never displaced by
  more of the same. Detectors live next to the state they watch; this crate
  never decides *when* a condition holds. See
  `docs/design/implemented/10-node-alarms.md`.

**Drivers — one behavior, three loops**

The planning logic (received frame → outgoing frames, due OGMs, due keepalives)
lives once in `wayfinder-driver-core`; each shell wraps it in a different event
loop. **A behavior change almost always belongs in the core, not a shell.**

- **libs/wayfinder-driver-core** — the shared, synchronous, allocation-free
  planning logic. A shell's event loop has three arms and each maps to one
  call: `handle_link_result` (a link produced a `recv` result),
  `poll_due_all` (the periodic timer fired) and `plan_dispatch` (a staged
  frame is ready to go out). The first two plan frames into an
  `OutgoingFrame` borrowing the caller's scratchpad and hand it to a
  `MeshSink` the shell implements (`Vec` on host, `heapless::Vec` on
  embedded); the third returns a `DispatchPlan`. No async, no interfaces, no
  I/O.
- **libs/wayfinder-driver** → the `std`/tokio shell: a `select!` loop, plus the
  concrete socket carriers a Linux node runs on. Transport-agnostic — host
  device and mesh interfaces are `FrameIo` carriers, so the same loop runs
  against real sockets and in-process test channels. `snoop.rs`
  (`McastSnooper`) snoops IPv4 IGMP to learn joined groups. Loop/transports
  gated behind the default `tokio` feature.
- **libs/wayfinder-embedded-driver** — the `no_std`, HAL-agnostic shell: a
  plain `async fn` loop the board's executor drives, racing each link's `recv`
  against the OGM timer with `embassy_futures::select`, staging into a fixed
  `heapless` buffer. No vendor HAL and no concrete time driver — a board
  supplies the `LinkT`s and a `Clock`. `run_with_mgmt` adds the management-API
  arm; it is unconditional, since every board wants it and every board already
  links an allocator for `tracing-core` regardless. Also owns node-identity
  persistence (`identity.rs`) over `wayfinder-storage`.
- **libs/wayfinder-tick-driver** — a synchronous, non-blocking shell for a
  caller that drives its own clock: no `LinkT` at all, interfaces are plain
  queues (`push_rx` → `tick` → `poll_egress`/`poll_local`). For tick-based
  simulation (a Python-driven physics sim) rather than a live node.

The transmit side is shared the same way: `plan_dispatch` makes the whole
decision (auth-tagging, egress resolution, the per-link transmit gate) and
returns *how much to send* plus *which interfaces*. Each shell only does the
I/O for the interfaces in that plan — a `LinkT::send` on embedded, a `DynLinkT`
send on the host, a queue push in the tick driver.

**A flood goes out every interface, including the one it arrived on.** There is
no interface-level split-horizon, and adding one back is a black hole rather
than an optimization — one interface is not one neighbor. Loop protection is
the engine's seqno high-water mark, not an egress exclusion. `Egress::Auto` in
`wayfinder-driver-core` carries the full argument.

It costs **N² OGM frames per Trickle round on a shared segment of N nodes**,
where it cost N — BATMAN-IV's normal flooding cost, and the first number to
look at if a duty-cycle-limited radio segment gets crowded.

**Host node & tooling**
- **libs/wayfinder-test** → `Switch` simulator + per-node harness for
  multi-node integration tests (no hardware). **Synchronous**: `TestRouter`
  drives `wayfinder-tick-driver` over plain queues, so the routing tests are
  plain `#[test]` with a virtual clock. `LinkTestRouter` keeps the async
  `wayfinder-driver` for the two suites that need a real `LinkT` (link I/O
  error policy, a real `RylrClient`) — which is also what covers the tokio
  driver's link handling.
- **libs/rylr998-sim** — an in-process AT-command simulator standing in for a
  real RYLR998/498 module, so a real `RylrClient` is drivable without
  hardware. `RylrSimulator` speaks the AT protocol over a
  `tokio::io::DuplexStream`; `LoraSwitch` fans `AT+SEND` between several
  simulators the way LoRa's shared broadcast medium would (filtering by network
  id/frequency/mode, applying per-link signal quality). Its own crate rather
  than a `#[cfg(test)]` module or feature on `rylr998`, so the `no_std`-first
  driver never carries tokio test scaffolding in its dependency graph.
- **libs/wayfinder-bench** — the packet-path benchmarks: how fast a node moves
  frames, measured at every layer from a `zerocopy` parse up to a full
  `push_rx`/`tick`/`poll_egress` cycle. Its own crate so `criterion`/`divan`
  stay out of the `no_std` crates' graphs, and because everything it drives is
  already `pub`. The load-bearing part is `src/lib.rs`'s fixtures, not the
  benches: each converges a router into the state whose cost it claims to
  measure and asserts it, since an unconverged router silently benchmarks the
  drop path instead. Also carries the allocation gate that keeps
  `wayfinder-driver-core` allocation-free.
- **libs/wayfinder-shark** — `tshark` Lua dissector for on-air BATMAN frames +
  pytest tests.
- **bins/wayfinder-tap** — the runnable node: assembles TAP + UDP links + mgmt-API
  listeners from YAML and hands them to a `wayfinder-driver::Driver`.
- **bins/wayfinder-tui** — `ratatui` dashboard (routing, link quality, OGM
  schedule, throughput/metrics, security tabs).
- **bins/wayfinder-web** → the same seven views in a browser, for reaching a
  node without a terminal and for supporting non-technical users, plus six the
  TUI has no equivalent for (five provider tabs and Firmware, which installs a
  signed update). Leptos in SSR mode: one crate built twice, into an
  axum server that holds the node connection and a wasm bundle that hydrates its
  markup. The browser never speaks the management protocol —
  `wayfinder-client` is tokio/rustls and does not build for wasm — so every node
  interaction is a `#[server]` function. The thirteen tabs sit in **two scopes**:
  a generally-available *Router* scope (the TUI's seven, plus Firmware) and an
  administrators-only *Provider* scope for what the node governs as the mesh's
  certificate authority. A node's two jobs, kept apart.
- **bins/wayfinder-ctl** (`wayfinderctl`) — CLI mgmt client + offline `cert`
  tooling. Subcommands are grouped by subject, and the groups mirror the two
  scopes `wayfinder-web` splits on: the node you name (`link`, `auth`,
  `firmware`, and the bare reads), versus `provider` (alias `ca`) — members, revocation, the
  enrollment queue, accounts and VPN peers — which is pointed at the CA and so
  needs its own `--connect`. `csr` carries an out-of-band enrollment; `cert` is
  the only offline half that touches authority state, and it operates on the
  mesh root seed, never on a provider's `ca-state.json`. `firmware sign` is
  the other offline command: it signs an image's manifest with the firmware
  signing key (design 31 §3.5), a different seed from the mesh root, and writes
  one `.wffw` bundle (manifest + image; `--manifest-only` for the bare manifest). `user`, `vpn` and
  `enroll` survive as hidden top-level aliases and `security` as a visible one,
  all folded into their grouped form by `Command::canonical`.
  `exporter` is the one subcommand that keeps running: a Prometheus scrape
  target in front of one node, read over the management API so that a board
  can be watched too. It holds its connection between scrapes because opening
  a serial port resets an ESP32.
- **bins/rylr998-cli** — a small host CLI for driving a RYLR998/498 module over
  a real serial port, for bringing up and debugging a LoRa link outside a full
  node. Split lib (`rylr998_cli::run_command`) + thin `clap` binary on purpose,
  so the command logic is testable against `rylr998-sim` while `main.rs` owns
  the only real-hardware bit.

**Bare-metal boards** (each binary its own `[workspace]`; see "Crates outside
the root workspace" above)
- **libs/wayfinder-nrf** → nRF52840 board support: the panic/HardFault
  handling, stack painting, FICR identity, `MeshLink` enum, USB management
  port, capacity profile and `node::run` bring-up sequence both nRF boards
  share. A board binary is then only its pins, flash layout and `memory.x`.
- **bins/wayfinder-nrf52840** — the DK (PCA10056).
- **bins/wayfinder-nrf52840-boot** — the DK's `embassy-boot` bootloader
  (design 31 §3.1), in its own `[workspace]` so the application's
  `embassy-nrf` features never unify into it. It boots the DK's A/B layout,
  read from the DK's `memory.x`: the application links at `0x7000` and runs
  only behind it, so flash a DK with `just flash-nrf52840` (both images), and
  `just hil-fresh` writes both after its erase. Its `embassy_nrf::init` must
  agree with the application's on `embassy-nrf`'s UICR-affecting features and
  LFCLK source, or the handoff breaks silently.
- **bins/wayfinder-nrf52840-dongle** — the dongle (PCA10059): no probe, no
  LFXO, less flash. Logs are readable only over the USB management port.
- **bins/wayfinder-stm32f411** — NUCLEO-F411RE, a LoRa-only relay on a
  non-Nordic Cortex-M: the proof the driver is HAL-portable.
- **libs/wayfinder-esp** — Espressif board support every ESP board shares: the
  durable identity, ESP-NOW bring-up (`espnow.rs`), the `MeshLink` enum, the
  `embassy-time` clock and the
  management serve loop (generic over the byte stream, since the boards differ
  there). One feature per chip (`esp32`, `esp32s3`, `esp32c3`, `esp32c6`), each only
  forwarded to the Espressif crates — **no chip `cfg` in its own code**, which
  is what lets one board's clippy stand for all of them. Push a peripheral
  difference into the board binary rather than `cfg` it in here.
- **bins/wayfinder-esp32** — the original ESP32 (Xtensa LX6). Runs the same
  `wayfinder_embedded_driver::Driver` the other boards do, on `esp-rtos`'s
  embassy executor, at its own capacity profile, over **ESP-NOW** on its
  own Wi-Fi radio. If the radio does not come up the interface is
  `MeshLink::Absent`, named `espnow(absent)`, and the node keeps serving the
  management API. That API is on UART0 — the part has no USB
  peripheral at all, so a dev board's USB socket is an external CP2102/CH340
  bridge and `wayfinderctl --serial` is the only way in. **That UART carries
  the management API and no console of ours**: one sharing it would
  desynchronise the framing, so this board selects no `wayfinder-log` text sink
  and its records are read back over the same port with `wayfinderctl logs`.
  Two things still write there and neither can be stopped from the application
  — the ROM and second-stage bootloaders on every reset, which is why
  `connect_serial` drains before its first frame, and `esp-backtrace` rendering
  a panic.

  Its identity and credential are durable: a seed minted once from the SAR-ADC
  TRNG (the bare `Rng` on this part is *pseudo*-random without the RF subsystem)
  and kept in a flash partition. **`partitions.csv` is this board's `memory.x`**
  — the only statement of where anything lives, since there is no linker script
  to carve a store out of. `identity.rs` reads that table back at runtime and
  asks for its partition by label rather than repeating an offset, so the two
  cannot drift apart. (That code, like the link and the serve loop, lives in
  `libs/wayfinder-esp`.)
  Xtensa has no usable upstream LLVM backend (stock nightly lists the target
  but cannot compile `compiler_builtins` for it), so the Xtensa boards are the
  ones whose compiler fenix cannot supply — see the `esp-toolchain` section of
  the justfile, `espupWrapped` in `flake.nix` and `nix/esp-toolchain`. Flashed
  over its ROM serial bootloader with `espflash` (`just flash-esp32`), not a
  debug probe.

  Two numbers worth knowing before sizing anything here. `esp-hal` gives the
  application `0x3ffb0000..0x3ffe0000` — **192 KB of DRAM**, not the part's
  headline 320 KB, the rest being ROM and Bluetooth reservations — and statics
  and stack share it, so a `.stack` of ~190 KB in a near-empty image is the
  linker handing out the remainder rather than a cost (194,684 bytes, i.e.
  ~190 KiB — every other DRAM figure here is bytes or KiB, so read it that
  way). The image leaves 112,840 bytes of it for stack in `--release`. The
  96 KiB heap the management API shares with the Wi-Fi driver is **not** in it:
  it fills `dram2`, the DRAM past the ROM's data that `linkall.x` leaves free
  once the bootloader is done.

  Its stack gate is **`just stack-budget-esp32`**, separate from `just
  stack-budget` for the same toolchain reason. It has no `memory.x` to read:
  the stack is cpu0's `_stack_end_cpu0.._stack_start_cpu0` from `linkall.x`,
  which `esp-rtos` hands its main task. `scripts/stack-budget.py` reads the
  Xtensa image with Espressif's GNU objdump: a frame is `entry a1, N` (plus a
  `movsp` past 32,760 bytes), and a call is almost always `callx8` through a
  register loaded by `l32r`, so the chain follows the literal. The deepest
  chain sits at 34% of a 60% limit.
- **bins/wayfinder-esp32s3** — the ESP32-S3 (Xtensa LX7, so **still the
  fork**), the same node as the ESP32 with one structural difference: its
  management API rides the **on-die USB-Serial-JTAG**, a CDC-ACM port with no
  bridge chip. `espflash` flashes through that same CDC-ACM port (resetting
  the part into its ROM download mode), and the controller's JTAG half is what
  `probe-rs` attaches through, so one cable flashes, debugs and manages it,
  and UART0 is free (it carries only `esp-backtrace`, pinned
  to `esp-println`'s `uart` feature so a panic is not written into a
  management frame by choice). Two things that are easy to get wrong: an
  async write to that port **blocks until the host reads**, so a client that
  vanishes mid-reply parks the serve loop (not the router — they are
  `join`ed) until the next one drains the leftover; and its `linkall.x` makes
  the flash `.text` segment `RWE`, which is a link-script artifact silenced by
  `--no-warn-rwx-segments` in `.cargo/config.toml`, not a fault. Same capacity
  profile as the ESP32 on purpose, with 128,480 bytes of stack against the ESP32's
  112,840 in today's release images: its 96 KiB heap is in the same DRAM (`just
  stack-budget-esp32s3`: deepest chain 30%). The same ESP-NOW link.
- **bins/wayfinder-esp32c6** — the ESP32-C6: the S3's node (management API on
  the on-die USB-Serial-JTAG, ring-only logs, the same profile and
  `partitions.csv`) on a **RISC-V** core, the one Espressif part on an
  **upstream target** (`riscv32imac-unknown-none-elf`, from fenix), so it is
  built, linted and stack-gated in CI like a Cortex-M board, and its workspace
  owns `libs/wayfinder-esp`. **Do not copy it to a C3 and expect it to link**:
  the `A` in `imac` is what supplies the atomic CAS `tracing-core` needs, and
  the C3 has none (see `.cargo/config.toml`, wf-dq4i). `stack-budget.py` reads
  it with a RISC-V parser that fails rather than guesses when it cannot
  resolve a frame or a call under a task poll. The same ESP-NOW link.
- **bins/wayfinder-wl55jc** — NUCLEO-WL55JC1 (STM32WL55JC), a LoRa relay on
  the **on-die sub-GHz radio**: `lora-phy` over the `SUBGHZSPI` peripheral,
  with `libs/lora-link`'s wire format and no external module. Two things about
  it differ from every other board here, and each is a silent failure if copied
  wrong: its Cortex-M4 has **no FPU** (so `thumbv7em-none-eabi`, not `eabihf`),
  and it has **64 KB of SRAM** and gets all of it only because the Cortex-M0+
  is never released. Like the Cortex-M boards it builds at `opt-level = "z"`
  with fat LTO, and here that is required to fit 256 KB of flash rather than a
  preference. The relay has no management port and no log ring (it does not fit
  yet — see `docs/design/25-stm32wl55-subghz-node.md`).

**Deployment targets** — the same `wayfinder-tap` binary, four ways
- **nix/modules/wayfinder.nix** — the NixOS service module every host
  deployment goes through. `services.wayfinder.config` is a freeform attrset
  serialised to JSON and handed to `--config`, so the binary owns the schema,
  not the module. It derives the node's privileges from that config
  (`rawNetworkAccess`): a `Tap`/`RawL2Egress` egress or a `RawL2`/`RawIp` link
  needs `CAP_NET_RAW`/`CAP_NET_ADMIN` and `/dev/net/tun`; a node carrying only
  UDP/LoRa/BLE — or no carrier at all — gets an *empty* capability set and
  systemd's filesystem sandbox instead. Don't add a capability here; add the
  carrier that justifies it.
- **nix/machines/orin-nano** — the Jetson, installed from a live USB built by
  `mkWayfinderSystem` (`<name>` is the installer ISO, `<name>-system` is what
  it installs).
- **nix/machines/wayfinder-ca** → the cloud certificate authority: a node with
  **no local egress**, holding the mesh root of trust and serving enrollment
  over the management API. It also runs the tunnel control plane (design 08),
  joins that tunnel itself, and carries one `UdpMulti` mesh link over it — so
  it routes as well as signs. Built by `mkCloudSystem` (no
  installer half — a cloud VM is installed by `nixos-anywhere` kexec-ing over
  the provider's stock image) and provisioned by `infra/oracle/`. Its four
  secret files are minted offline with `wayfinderctl cert` and never enter this
  repo or the Nix store. Verified without a cloud account by
  `nix build .#wayfinder-ca-provider`. See
  `docs/design/implemented/11-cloud-auth-provider.md` — which also records why
  Cloudflare (no TCP/UDP ingress) and GCP (external IPv4 is billed) were
  evaluated and rejected, so that is not re-litigated.
- **containers/Dockerfile + docker-compose.yml** — the container path, for a
  host that is not NixOS. `docker-compose.vpn.yml` is the optional second half:
  a `tailscaled` container plus `containers/node-vpn.yml`'s `UdpMulti` link to
  the CA's tunnel address, the container equivalent of what `mkCloudSystem`
  gives a NixOS spoke. An *override* file rather than a profile because the node
  has to move into the tunnel container's network namespace
  (`network_mode: service:tailscale`) — most hosts already run a tailscaled of
  their own, and one daemon cannot hold two tailnets. The two admissions a node
  needs — mesh membership and a tunnel registration — are taken separately and
  neither is a file an operator places: the mesh half from the dashboard's
  Security tab (the node's own seed, off the shared `state` volume, is full
  management access while it has no trust anchor), persisted to
  `runtime_state_path` so it survives a restart; the tunnel half from the
  `ctl-vpn` sidecar, as `wayfinderctl --connect <ca> --cert-from 127.0.0.1:7700
  provider vpn enrollment`, which reads back the certificate the node is
  already running under rather than making the operator mint a second copy of
  it, and execs `tailscale up` against the daemon's shared socket
  (`--print-command` to see the line instead). That preauth key is minted for
  this node's MAC, which is the only record correlating a tunnel peer with a
  mesh node (`wayfinder_server::vpn::hostname_for`). Which authority the node
  answers to stays a runtime choice throughout: the same Security tab moves it
  to another mesh over `SetAuth`.

A node needs neither a local egress nor links: `local_egress` absent gives the
driver a `NullEgress` local device, which is the certificate-authority posture.
That is *the* thing to keep working when touching `wayfinder-tap`'s startup.

## Key design patterns

- **Zero-copy parsing** — `zerocopy` for packet handling without allocations;
  wire structs derive `FromBytes`/`IntoBytes`/`Immutable`/`KnownLayout`.
- **Async I/O** — `embedded-io-async`; `LinkT` is a native `async fn` trait
  (static dispatch on embedded), dynamic-dispatched via `dynosaur`'s `DynLinkT`
  on the host.
- **Trait-based abstraction** — routing engines (`MeshRoutingEngine`), mesh links
  (`LinkT`), and driver transports (`FrameIo`) are all traits.
- **No-std compatibility** — the core uses `heapless` fixed-capacity collections;
  host concerns live in `std`-gated crates/features.

## Edition note

Many crates use `edition = "2024"`, not yet stable as of the knowledge cutoff. Be
aware of edition compatibility when editing `Cargo.toml` files.
