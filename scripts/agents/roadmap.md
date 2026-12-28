# Agent roadmap

The backlog the agent team draws tasks from, and the place Ben steers it. An
agent takes **the first unchecked item in its lane that is not already covered
by an open PR**, breaks it down if it is bigger than one PR, and ticks it off
in the PR that finishes it. Reorder or edit this file to redirect the team; it
is read from `origin/main` on every run, so a change takes effect once merged.

For a single piece of work, such as one phase of an accepted design doc, a
bean is the finer lever: an open bean tagged `agent::<role>` outranks this
file for that role (`author.md`, `work` step 4). Like this file, it takes
effect once merged.

Direction (chosen 2026-11-26): software-only work first, focused on
**adversarial modelling in the sim** and **AI on the Orin**. They are one plan:
attacks produce exactly the scenarios where classical TQ is wrong, which is
what `ml/README.md` says the learned next-hop model is missing.

## Hardware freeze (2026-12-19 to 2027-01-02)

Ben has no boards for these two weeks, so nobody can run a HIL job or flash
anything, and he cannot answer a request for one. The `firmware`, `hil` and
`footprint` timers are off. The team's focus is **routing, the public site,
simulation and training models**, in that spirit:

- **No work whose proof is a board.** Do not open a PR that waits on a HIL run,
  and do not ask Ben for one. If a task needs hardware to finish, file or
  update its bean with what you found and pick something else.
- **routing:** the open routing bugs first, in this order: wf-166
  (design 34, accepted 2026-12-21), wf-227 (design 41) and wf-230 (design 43,
  path slots). Then the design doc for wf-wa92 (traffic classes), then R.2.
- **ml:** Phase 2. 2.1 (design 46, accepted 2026-12-22) is being
  built (wf-7m5g). Until its features reach the sim (wf-wjq8), 2.2 runs as an
  **OGM-features-only baseline** on the attack scenarios: retrain, and report where it fails and why, which is the measurement that
  says what 2.1's signal must add. State it as a baseline, not the fix. Then
  the learned-model epics (wf-9, wf-10) and the sim bug wf-223.
- **marketing:** the Marketing section below. New this freeze.
- **security:** wf-qnp6 first (wf-0ovf, then wf-bw8g), then wf-197, wf-121
  (design 36 is accepted) and its section. What is left of wf-105 is board
  wiring (wf-185), which is not this lane's.

## Where the sim stands

`sim/scenarios/red_team.py` (~47 protocol attacks, HELD / BY DESIGN / GAP
verdicts, HTML report), `captured_device.py`, `jammer_map.py`; primitives
`Simulation.inject`, `flood`, `wiretap`, `add_jammer`, `forge.*`.

Gaps in the attacker model:

- Attackers are outsiders injecting bytes; there is no **insider that
  misbehaves at forwarding**.
- Wiretaps attach to a named link, not a position: eavesdropping is not
  range- or terrain-aware.
- The jammer is wideband only (`interference.py` notes reactive and
  protocol-aware jammers are unmodelled).
- Attacks are isolated unit tests on `PerfectWire`, not mission-impact
  measurements.

## Phase 1 — sim (lane: ml-engineer)

The ml-engineer owns *all* simulation: adversarial work, characterisation and
modelling alike. The items below are the current adversarial priority. When
none of them is actionable (all in flight, or blocked), the next work is
characterisation or modelling that the sim lacks, for example:

- convergence and reroute time versus topology size, density and mobility;
- OGM overhead versus Trickle parameters;
- validating the channel and terrain models against real-radio numbers.

Propose such work as a new roadmap item in the PR description, because this
file is Ben's to edit.

- [x] **1.1 Insider misbehaviour** on captured nodes: blackhole, grayhole
  (drop %), **selective forwarding** (relay OGMs, drop data — TQ stays
  perfect, so BATMAN routes *into* the attacker), delay, **wormhole** (two
  colluding radios tunnel authenticated OGMs). Implement in Python by filtering
  a captured node's egress by BATMAN packet type (`forge.PACKET_*`); no
  `wayfinder-py` change expected. Add a `selective_forwarding.py` scenario on an
  existing field topology measuring delivery ratio and TQ over time; add
  wormhole/blackhole cases to the red-team battery. Expected verdicts: GAP —
  that is the point.
- [x] **1.2 `Adversary` actor**: position, mobility, radio, power/duty budget,
  a policy hook on each frame/tick. Subsumes wiretap/inject/jammer into one
  physical model.
- [x] **1.3 Reactive and partial-band jammers** plus a **frequency-hopping
  channel model**; metric = attacker energy per denied packet, hopping vs not.
- [x] **1.4 Scenario randomisation** from a seed (node count, mobility, channel
  parameters, attacker placement). Also closes `ml/README.md` gap #1.
- [x] **1.5 Sweeps** (`sweep.py`): delivery vs number compromised,
  time-to-reroute, worst-case jammer placement. Charts for wayfndr.dev/sim.

## Sandbox in the browser (lane: ml-engineer)

Design 42 (`docs/design/42-browser-simulation-sandbox.md`) is accepted, and
its engine (phase 1, `libs/wayfinder-sandbox`) merged in #254. Nothing on
wayfndr.dev uses it yet: getting it onto the site is the point, so this
section outranks Phase 2 below. Each remaining phase has a bean tagged
`agent::ml`. Take them in this order, which differs from the doc's §4 so that
the page ships first:

- [x] **SB.1 Read-only page** (wf-250, design 42 phase 3): wasm bindings, the
  worker, `/sim/sandbox/` with presets, play controls, live view and charts,
  and the CSP change. Settle §9's bindings question in the PR.
- [x] **SB.2 Parity** (wf-249, phase 2): `wayfinder_sim.sandbox.load` and the CI
  test that runs one scenario file through both engines (§5).
- [x] **SB.3 Editor and sharing** (wf-251, phase 4).
- [x] **SB.4 Lab integration** (wf-252, phase 5): "Open in sandbox" from the lab
  scenarios that fit.

All four shipped (#351, #368, #375, #382, #387, #388): the sandbox is live
and linked from the landing page's nav and from the lab.

## Phase 2 — models (lane: ml-engineer)

- [x] **2.1 Design doc: a data-plane signal** for the router (e.g. per-neighbour
  end-to-end delivery). No model can catch a selective forwarder from OGM-only
  features, and this touches shared crates, so it is a design doc first —
  the agent writes the doc, Ben decides. Design 46, accepted; built under
  wf-7m5g.
- [ ] **2.2 Retrain next-hop** on the attack scenarios (after 2.1 lands).
- [ ] **2.3 Misbehaving/jammed-neighbour detector** feeding the existing alarms.

## Phase 3 — Orin (not yet assigned; needs Ben)

`nix/machines/orin-nano`, CUDA 8.7 already configured.

- `ort` + TensorRT EP in `wayfinder-tap` behind the `argmax(last_tq)` seam.
- **Shadow mode first**: score, log disagreement with BATMAN as a metric, do
  not act. Enable only once sim + HIL back it.
- Honest framing (from `ml/README.md`): the 11-input model runs in
  microseconds on CPU. The GPU earns its place in training sweeps and heavier
  on-node detection, not this forward pass.

## Frequency hopping (decided: software MAC, not a new radio)

- The WL55 (SX126x-based) has no LoRa FHSS; LR-FHSS is TX-only. Do slow
  per-packet/slotted hopping in software via retuning.
- FCC 15.247 (902–928 MHz): <250 kHz channels → ≥50 hops, ≤0.4 s per 20 s,
  up to 1 W; 250–500 kHz → ≥25 hops, ≤0.4 s per 10 s, 0.25 W if <50 channels.
  500 kHz LoRa may already qualify as digital modulation (1 W without hopping).
- It does not beat a full-band jammer. The hard part is the mesh: broadcast
  OGMs assume a shared channel, so hopping needs time sync (clock-trust work),
  rendezvous/rejoin, and reworked flooding.
- Order: model it in the sim first (1.3) → design doc → WL55 implementation
  validated by HIL (Ben).

## Security (lane: security-engineer)

`type::security` and bug beans in the lane come first (`rules.md`). The router's
credential plane (`libs/wayfinder/src/auth/`) is in this lane, so wf-127 (the
pairwise replay check has no reorder window) and wf-121 (the next-hop proof
passes through a wormhole) are too.

- [ ] **S.1 Design 27 §10 gate spike, part 1: the AEAD.**
  ChaCha20-Poly1305 with the 8-byte-ICV construction, pinned to RFC 8439
  vectors. Its flash cost and cycles/byte in `wayfinder-bench` on
  `thumbv7em-none-eabihf` and `thumbv7em-none-eabi` (the WL55 image). The
  bench is out of lane: keep it to the measurement.
- [ ] **S.2 Gate spike, part 2: fragment counts with the overhead.** Extend
  `extended_format_collapses_realistic_ogm_fragment_counts`
  (`libs/blue/src/frame.rs`), and add the equivalents for `ieee802154` and
  `lora-link`, covering every message §10 lists at SecTAG versions 0 and 1.
  Then apply §10's decision rule, and write the verdict into design 27. Ben
  decides whether the gate passes.
- [ ] **S.3 `wayfinder-linksec`** (only after Ben passes the gate): SecTAG,
  AEAD, replay window, the exchange messages and their state machine, with
  §11's tests and fuzz targets. Creating the crate needs Ben's OK on the
  workspace edit.
- [ ] **S.4 Red-team battery upkeep:** a case for each new attack primitive
  the ml-engineer builds (insider forwarding, wormhole, …). Keep every
  verdict backed by a test.

## Routing core (lane: routing-engineer)

Routing bugs come first (`rules.md`): today that is wf-117 (the reported
`best_next_hop` is not the hop frames go to) and wf-120 (a keyless delayed OGM
repeat makes a persistent two-node loop), both found and measured by the
ml-engineer's sim scenarios.

- [x] **R.1 Land the `handle_frame_with_metrics` split** (wf-25): the refactor
  in ebd60ce that never got a review. Rebase it onto `main`, keep it
  behaviour-preserving, and show that with the existing tests and
  `just bench-against main` on the packet path.
- [ ] **R.2 Router halves of accepted designs.** When another lane's design
  doc is accepted and needs router state (for example 2.1's data-plane
  signal), build the `CentralRouter` part and its accessor. Ask the owning
  role for the rest in a bean.
- [x] **R.3 Design doc: the routing core's footprint** (wf-72): where
  `CentralRouter`'s RAM and flash go per capacity profile, measured, and
  which levers are left. A design doc, not code.

## Firmware (lane: firmware-engineer)

There is no hardware on the agents' box (`rules.md`), so every item here ships
with board-free evidence (cross-compile, clippy, `stack-budget`, ELF numbers),
and with the HIL steps Ben should run when the real proof is on a board. wf-106
(the nRF HardFault on management attach) is a HIL run, so it is Ben's, not
this lane's work.

- [x] **F.1 A flash-layout gate** (design 31 §7, useful before it ships). Read
  each Cortex-M board's `memory.x`, its `DURABLE_STORE_BASE` and its part's
  flash size, and fail if the image region and the durable store overlap or
  run past the part. Like `stack-budget`: a property decidable from the
  layout, checked rather than remembered. Its `justfile` recipe and CI line
  wait for Ben.
- [x] **F.2 `libs/wayfinder-fwupdate`** (design 31 §3.4), only once Ben
  accepts the design (#151). The manifest, the `FirmwareSlot` trait and the
  `Updater` state machine, test-first against an in-memory slot. No board
  wiring in the same PR.
- [x] **F.2b The firmware RPCs and `wayfinderctl firmware`** (design 31 §3.3,
  §10): the four request kinds, `RequestFacet::Device`, the embedded
  management arm handing them to a board's `FirmwareSlot`, and `wayfinderctl
  firmware sign|push|status`. **Ben is doing this one himself; do not take
  it.** It is the step every board half below needs before an update can
  reach a board.
- [ ] **F.3 Board halves of design 31**, one board per PR, in the doc's order
  (DK, ESP32, dongle), after F.2. Each needs Ben's HIL run before merge.
- [ ] **F.4 The WL55 footprint** (wf-75, wf-74): the levers design 28 measured,
  one per PR, each quoting flash and statics before and after.
- [x] **F.5 `stack-budget` for the ESP32**: the Xtensa half of
  `scripts/stack-budget.py`'s frame parser (root `CLAUDE.md` says why it is
  absent). Needs the esp toolchain on the box. If it is missing, write the
  design and stop.
- [ ] **F.6 ESP32 mesh medium** (wf-65, wf-69, wf-70): design doc first. The board
  routes over nothing today.

## HIL (lane: hil-engineer)

Design 43 (`docs/design/43-hil-rack.md`) is accepted, and its §10 phases are
this lane's order. The rack exists: the Pi (`nix/machines/hil-rig`, hostname
golda) runs the GitHub runner, with an nRF52840 dongle and a NUCLEO-WL55JC on
its hub and a NanoPi on its DUT segment. There is no hardware on the agents'
box (`rules.md`), so every item ships host tests, and the HIL run Ben should
start for what only the rack can show.

- [x] **H.1 The prebuilt test archive** (design 43 §4.4, phase 1):
  `.#wayfinder-hil-archive`, a crane derivation running `cargo nextest
  archive -p wayfinder-hil`. Settle §9.1 first: whether nextest runs an
  archive without `cargo` on the box. `nix/default.nix` and `flake.nix` are
  Ben's, so the PR waits for him.
- [x] **H.2 Running a job** (design 43 §4.7, phase 1): `nix run .#hil` and
  the rig's `hil-run.nix`, with steps 1, 2 (archive only), 4 and 6 and rig
  health reported apart from test failures. It replaced the first version, a
  GitHub runner and `hil.yml` (design 43 §6.1).
- [x] **H.3 Firmware from the cache** (design 43 §4.4, phase 2):
  `WAYFINDER_HIL_FIRMWARE` in `firmware.rs`, test-first (the §10 test that it
  returns the prebuilt image and never invokes `cargo`). The `.#firmware-*`
  derivations wait for Ben.
- [x] **H.4 Switched power** (design 43 §4.5, phase 3): the `power` table in
  `inventory.rs` and `Board::power_cycle()`, with §10's failing tests first.
  The rack's hubs are generic Realtek RTS5411s: whether they switch per port
  (`uhubctl` reports `ppps`) is a HIL question for Ben, asked in the PR.
- [x] **H.5 `[[host]]`** (wf-260, design 43 §4.6, phase 4): parse it, attach
  over TLS. The NanoPi is at `10.77.0.10` on the rig's DUT segment, and its
  entry waits commented out in golda's `hil.toml`.
- [ ] **H.6 A `hil` binary** in `libs/wayfinder-hil`: `discover`, `list`,
  `health`, and later `power`, replacing `hil-devices`, `just hil-list`'s
  shell half and `nix/machines/hil-rig/hil-discover.sh`. `discover` uses the
  harness's own `usb.rs` matching, so the draft and the harness cannot
  disagree, and can ask a management port what board it is.

## Footprint (lane: footprint-engineer)

This lane measures and files; it never builds (`footprint-engineer.md`). Each
item ends in the beans its findings justify, never in a code change.
Regressions in CI's `footprint` artifact come before every item here.

- [x] **P.1 The baseline ledger.** Replaced by a measurement instead of a
  document: CI measures every board it builds on every run
  (`scripts/footprint.py`), uploads the `footprint` artifact, and shows a
  PR's change against `main` in the job summary. The ESP32 and ESP32-S3 are
  not in it because CI cannot build them.
- [ ] **P.2 Re-check designs 28 and 37.** Their levers were measured at an older
  commit. Re-measure each still-open one against `HEAD`, update its bean's
  numbers, and mark the ones that no longer hold.
- [ ] **P.3 An idle node's wake-ups.** For each board's default config, every
  timer the node arms with no traffic (Trickle, keepalives, table ageing,
  polling loops), and the wake-ups per minute they add up to. The question is
  what keeps the core out of sleep, and which of it is necessary.
- [ ] **P.4 Airtime per Trickle round on LoRa.** Bytes and frames on air per OGM
  round for a shared segment of N nodes (the N² flood cost in the root
  `CLAUDE.md`), at the RYLR998's and the WL55's settings, against the band's
  duty-cycle limit. At what N does a segment run out?
- [ ] **P.5 CPU on the packet path.** What `wayfinder-bench` can and cannot say
  about a Cortex-M: whether a deterministic instruction count (in the way
  `bench-alloc` counts allocations) is feasible as a gate, and what a HIL
  cycle measurement (DWT `CYCCNT`) would need from the rack. Beans for the
  owners, not a harness.
- [ ] **P.6 A footprint budget per board** (design doc, `Status: Proposed`):
  the flash, statics and stack each board should stay under. The gate exists
  (`scripts/footprint-budget.toml`, checked in CI), but its budgets are a
  tripwire set at each board's size plus about 10%, not a decision. The doc
  says what each should be and why; Ben accepts it, then the budgets move.

## Infrastructure (lane: infra-engineer)

Bugs in the lane come first (`rules.md`): today that is wf-82. A change to
`.github/`, `.crew/` or `scripts/agents/` ends as a diff in a bean for Ben
(`infra-engineer.md`).

- [ ] **I.1 `wayfinder-bench` links in the devShell** (wf-82). Then design the CI
  line for `bench-smoke`, the only check that the bench fixtures still
  converge, with what it adds to a run.
- [ ] **I.2 The DK's flash budget is checked on the image that ships** (wf-d6kf):
  the `justfile` half here, the workflow half as a diff, and the new number
  for Ben to set.
- [ ] **I.3 Where CI's minutes go.** From recent runs of `ci.yml`: time and cache
  hit rate per job, which jobs run for changes that cannot affect them, and
  which have failed for a reason other than the change. The result is one
  bean per finding worth fixing, each with its number.
- [ ] **I.4 Two mesh nodes on one machine** (wf-2n0d), once design 65 is merged.

## Marketing (lane: marketing-lead)

The public site at wayfndr.dev, except the lab and sandbox under `/sim/`
(the ml-engineer's). Every merge publishes it, so each item is one finished,
previewed PR. `www/README.md`'s rules on claims apply to every one.

- [ ] **M.1 Audit the page against `main`.** Read what the landing page says,
  then `git log` since it last changed: boards added (the ESP32, ESP32-S3 and
  ESP32-C6), signed firmware updates (design 31), the browser sandbox. Fix
  what is stale or missing, and remove what no longer ships. Each claim in
  the PR cites the code that makes it true.
- [ ] **M.2 Bring visitors to the sandbox and the lab.** The sandbox is the
  one thing a visitor can try in a minute, with no install. Give it a place
  on the landing page beyond the nav link, with the lab beside it. The pages
  themselves stay the ml-engineer's; ask them for a peer review.
- [ ] **M.3 The getting-started path.** From the page's start section to
  something running: the sandbox, the docker sim, a node from `cargo run`.
  Check that every command the page gives works on a clean checkout, and say
  in the PR how you checked.
- [ ] **M.4 Accessibility, weight and search.** A Lighthouse and a11y pass
  over the landing page; meta descriptions, the `sitemap.xml` entries for
  `/sim/` and `/sim/sandbox/`, and a current `og.png`. Report the scores
  before and after.
