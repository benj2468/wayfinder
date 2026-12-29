# Design: a simulation sandbox in the browser

**Status:** Accepted (approved on #238). §9 records the decisions. Phase 1
(the engine, `libs/wayfinder-sandbox`) is implemented by #254, and phases 2–5
by wf-249–wf-252.

**Scope:** a new `libs/wayfinder-sandbox` crate (a simulation engine around
`wayfinder-tick-driver`), its wasm build, a page at `/sim/sandbox/`, a scenario
file format shared with the Python simulator (`sim/`), and one CSP change in
`www/_headers`. **Not touched:** the router (`libs/batman`, `libs/wayfinder`),
`wayfinder-driver-core`, the tick driver's API, and the existing lab scenarios
and their exported results. The Python simulator gets a loader for the new
scenario format; its engine does not change.

## 1. Motivation

The simulation lab (`/sim/`) shows nine fixed experiments. A reader can see
what the mesh does when *our* relay dies, but not when *theirs* does: their
node count, their spacing, their jammer in their spot. "Let me try it" is the
most persuasive thing a mesh-routing page can offer, and the lab's claim —
*the real router, not a model of it* — is exactly what makes that worth
building rather than a canned animation.

The obstacle is where the simulator runs. Today it is Python (SimPy) driving
the router through a PyO3 extension (`libs/wayfinder-py`). The site is
static, on Cloudflare Pages, with `connect-src 'none'`. A browser cannot run
any of that, and the site has no server to run it for them.

The opening fact that makes this tractable: **the router already builds for
the browser.** `cargo build -p wayfinder-tick-driver --target
wasm32-unknown-unknown --release` succeeds on `main` today, unmodified. The
core is `no_std` and heap-free, and the tick driver is the synchronous
push-rx / tick / poll-egress shell built for "a caller that drives its own
clock". A browser tab is that caller.

## 2. Goals / non-goals

**Goals**

- A visitor places nodes on a canvas, marks a source and a destination, places
  jammers, schedules events (kill a node at *t*, revive it at *t′*), presses
  Run, and watches routes form, break and heal: delivery and airtime charts
  update live.
- **The real router.** Every node is a `wayfinder_tick_driver::Driver` running
  the same code as the boards. This is the line between the sandbox and an
  animation, and it is not negotiable.
- **Entirely client-side.** No backend, no account, nothing to pay for or
  abuse. The page stays a static asset.
- **One scenario format, two engines.** A scenario designed in the browser can
  be exported and re-run at full fidelity by the Python simulator, and a
  lab scenario can open in the sandbox.
- **Reproducible.** A seeded run gives the same result on every machine, and a
  design is shareable as a link.

**Non-goals (v1)**

- **Measurement.** Sandbox results are labelled "sandbox", never quoted as lab
  results. The lab's numbers keep coming from the Python scenarios.
- Terrain, orbits, mobility. These are the Python simulator's heaviest models
  (`terrain.py`, `mobility.py`) and none is needed for the "kill a relay, add
  a jammer" story. Mobility (waypoints) is the likeliest v2.
- Mesh authentication *in the scenario format* and on the page. The engine
  itself gained signed runs and attacker radios for the attack game
  (wf-gm02), as an engine API rather than a scenario field; §3.7 records why.
- Multiple interfaces per node, or mixed media. One shared channel in v1.
- Saving designs server-side, multi-user editing, or embedding elsewhere.

## 3. Design

### 3.1 Where the engine runs: in Rust, beside the router

```
 ┌──────────────── Web Worker ────────────────┐      ┌──── page ────┐
 │ wasm module (libs/wayfinder-sandbox)       │      │ sandbox.js   │
 │                                            │      │              │
 │  Engine ── event queue (virtual clock)     │ ◄──► │ editor (SVG) │
 │    ├─ Driver × N  (wayfinder-tick-driver)  │ msgs │ playback     │
 │    ├─ Channel: free-space path loss        │      │ live charts  │
 │    ├─ Medium: airtime, collisions, duplex  │      │              │
 │    ├─ Jammers, events, streams             │      └──────────────┘
 │    └─ Snapshot → { links, routes, stats }  │
 └────────────────────────────────────────────┘
```

The engine (event queue, channel, medium, traffic) is written in Rust in the
same crate as the bindings, and compiled with the router into one wasm module.
JavaScript is only the editor and the renderer. Why this split rather than a
JS engine is §8. It means:

- No per-frame crossing of the JS ↔ wasm boundary. The page asks for a
  snapshot per animation frame (~60/s); thousands of router frames per
  simulated second stay inside wasm.
- The engine is a normal Rust crate with normal `#[test]`s, test-first like
  everything else in the repo, testable on the host without a browser.
- It runs in a **Web Worker**, so a 64-node run at 100× speed never blocks the
  editor.

### 3.2 The engine (`libs/wayfinder-sandbox`)

A `std` crate (wasm32 has `std`; nothing here needs `no_std`) that mirrors the
Python engine's scheme closely enough that parity (§5) is a fair comparison:

- **Clock and scheduling.** A binary-heap event queue on a virtual clock in
  milliseconds. Each node ticks on its own cadence, `i_min / 4` clamped to
  `[10, 1000]` ms, the same rule as `scenario.py`'s `_TICK_INTERVAL_DIVISOR`,
  for the same reason (a shared grid synchronises every node's emissions).
  Each egressed frame is evaluated per receiver and, if delivered, scheduled as
  its own event after its airtime.
- **Channel.** A port of `FreeSpacePathLoss` (`channel.py`): path loss → RSSI
  with per-frame fading → delivery probability (logistic, with
  `delivery_steepness`) → link quality stamped on `push_rx`'s metrics. Hard
  range cut-off. Parameters: TX power, frequency, max range.
- **Medium.** A port of `medium.py`'s `Medium`: airtime per frame (`FixedRate`
  in v1; `LoRaPhy` time-on-air is left out of phase 1, §9 item 5), one frame
  at a time per radio with a bounded queue of 32 frames (`queue_drops` counts
  the overflow), collisions with capture (`capture_db`), half-duplex. No duty
  cycle in phase 1.
- **Jammers.** A port of `interference.py`'s `Jammer`: a position, a power,
  an active window. It adds its received power to the interference sum at each
  receiver it overlaps, through the same capture rule as colliding frames.
- **Traffic.** Constant-rate streams (`src → dst`, rate) with sequence-numbered
  payloads, as `traffic.py` does, so delivery is counted from packets that
  arrived, not from routing tables. The lab's rule carries over: an answer is
  read off delivered traffic wherever traffic can give it.
- **Events.** Kill node at *t* (it neither sends nor hears), revive at *t′*
  with a *fresh* router (a reboot, as `fail_node` does).
- **RNG.** A seeded, portable PRNG (e.g. `rand_pcg`), never the platform's, so
  a seed reproduces bit-for-bit across browsers and on the host.

The engine owns no rendering decisions. It exposes:

```rust
/// Build from a scenario (§3.3). Fails with a reason a page can show.
pub fn Engine::new(scenario: &Scenario) -> Result<Engine, ScenarioError>;
/// Advance the virtual clock to `t_ms`, processing every event before it.
pub fn Engine::run_until(&mut self, t_ms: u64);
/// What the page draws: per-node up/down and neighbour count, per-link
/// quality as each router sees it, each stream's current path (walked
/// hop by hop through the routers' own tables), and cumulative counters
/// (per node: frames sent and received, airtime, and each kind of loss;
/// per stream: packets sent and delivered).
pub fn Engine::snapshot(&self) -> Snapshot;
```

**The snapshot's counters are cumulative from the start of the run, not
windowed** (decided in phase 1). The page gets a windowed figure by differencing
two snapshots it already holds, `(after − before) / (t_after − t_before)`, so
the engine carries no window length and the page picks its own. The windowed
figures the page draws are:

- **Delivery ratio** of a stream: `Δdelivered / Δsent`.
- **Frames/s** of a node: `Δtx_frames / Δt`.
- **Airtime share** of a node: `Δtx_airtime_us / Δt`, the fraction of the
  window that node kept its transmitter on. This replaces "channel busy share".
  On a plane with a range cut-off there is no one channel to be busy: each
  receiver hears a different subset of transmitters. And summing the per-node
  airtimes over-counts, because overlapping transmissions (a collision, or two
  nodes out of each other's range) are each counted in full, so the sum can
  pass 100%. The page shows per-node airtime share, and never a sum of it
  presented as a channel figure.

A powered-off node reports `neighbours: 0` and contributes no links: its router
keeps its tables frozen until a revive rebuilds it, and the page must not draw
them as live. A stream's path is still walked through a dead router's frozen
table, because that is the route traffic is actually being sent along until
the routers upstream notice.

`Snapshot` reads the router through `CentralRouter`'s existing observability
accessors (the ones the management API and `wayfinder-py`'s
`originator_table`/`link_quality_records` already use) — which is also why
metrics live in the router, per the root `CLAUDE.md`: they exist here for free.

### 3.3 The scenario format

One versioned JSON document, the contract between the editor, the engine and
the Python simulator:

```json
{
  "schema": 1,
  "seed": 7,
  "duration_s": 120,
  "radio": { "tx_power_dbm": 24, "max_range_m": 700, "freq_hz": 2.4e9,
             "bitrate_bps": 250000, "capture_db": 6,
             "noise_sigma_db": 1.5, "delivery_steepness": 0.3 },
  "router": { "trickle_ms": [1000, 8000], "keepalive_ms": null },
  "nodes":   [ { "name": "hq", "x": 0, "y": 0 }, ... ],
  "jammers": [ { "x": 450, "y": 0, "power_dbm": 20,
                 "on_s": 30, "off_s": null } ],
  "streams": [ { "src": "team", "dst": "hq", "rate_hz": 10, "start_s": 20 } ],
  "events":  [ { "at_s": 60, "kill": "n12" }, { "at_s": 120, "revive": "n12" } ]
}
```

Positions are metres on a flat plane. `radio.noise_sigma_db` (per-frame
Gaussian RSSI jitter, in dB) and `radio.delivery_steepness` (the width of the
delivery waterfall, in 1/dB) are optional and default to `FreeSpacePathLoss`'s
own defaults, 1.5 and 0.3; a loader must read them when present. An optional
top-level `mac_seed` (a u64, absent by default) numbers the unsigned nodes'
automatic MACs under a prefix drawn from it rather than `02:00:00:00:00`, the
same in both engines, so that a run's seed can reach the routers' Trickle
jitter (wf-k9ff, `sim/README.sim.md`). Unknown fields
are an error (the Python loader must reject them too), so a typo is never
silently ignored. The format is deliberately the subset of
the Python `Simulation`'s constructor arguments the sandbox implements. That
gives the two-way bridge:

- **Sandbox → lab fidelity:** `wayfinder_sim.sandbox.load(path)` builds a
  `Simulation` from the same file. "Export" in the editor downloads it (the
  page hands the viewer a blob — no network). A design the visitor cares about
  can be re-run in the full simulator, with every model it has.
- **Lab → sandbox:** a lab scenario whose topology fits the format (failover
  does today) also publishes the scenario, in its result's `sandbox` field
  (§9 item 22), and its section gets an "Open in sandbox" link to
  `/sim/sandbox/?lab=<slug>` (item 23).

**Sharing** is the scenario, compressed (`CompressionStream('deflate-raw')`)
and base64url-encoded into the URL **fragment** (`#s=…`), which never reaches
the server. A 12-node design is a few hundred bytes. A fragment that fails to
decode or validate opens the default preset with a note, never a broken page.

### 3.4 The page (`/sim/sandbox/`)

Hand-authored like the rest of `www/` — no framework, no bundler:
`index.html`, `sandbox.js`, `sandbox.css`, plus the generated
`wayfinder_sandbox.js` + `wayfinder_sandbox_bg.wasm` from `wasm-bindgen`
(§3.6). The lab's tokens and `lab.js`'s chart conventions are reused.

- **Canvas (SVG).** Tools: *node*, *source/destination* (a stream between
  two nodes), *jammer*, *select/drag*, *delete*. Range rings appear on hover.
  Events are set from a node's or jammer's popover ("kill at 60 s").
- **Run.** Play / pause / restart, speed 1×–100×, seed. Each animation frame
  calls `run_until(now × speed)` in the worker and redraws from the snapshot:
  links shaded by the router-reported quality, each stream's live path
  highlighted (the setup diagram's blue), dead nodes crossed out (its red),
  jammer footprints (§9.9).
- **Live charts.** Delivery ratio per stream and frames/s per node (§9.7)
  over time, drawn with the lab's chart code. Two charts, not more; the lab
  just learned that lesson.
- **Presets.** "Kill a relay" (the failover grid), "Jam the gateway", "Line of
  relays", and "Blank" with the editor in phase 4 (§9.8). The default preset is the failover grid, so a first-time
  visitor presses Run and sees the headline behaviour without designing
  anything.
- **Limits, stated on the page:** up to 64 nodes, 8 jammers, 8 streams,
  600 simulated seconds. These bound runtime and memory, and the page says why
  a limit was hit rather than slowing to a crawl. The engine also bounds every
  other field, because a shared link is attacker-chosen JSON (§6) and each of
  these is a way to make a visitor's tab do unbounded work or meet a
  non-finite number. `Scenario::validate` enforces them and names the field in
  its error; the constants are in `libs/wayfinder-sandbox/src/scenario.rs`.

  | Field | Bound | Why |
  |---|---|---|
  | `events` | at most 256 (4 per node) | each is a scheduled event |
  | `streams[].rate_hz` | `(0, 100]` | with 8 streams and 600 s, at most 480 000 packets |
  | `radio.bitrate_bps` | `[100, 1e10]` | below 100 bps a full frame is on the air for minutes |
  | `router.trickle_ms`, `router.keepalive_ms` | `[10, 600 000]` ms, `i_min ≤ i_max` | the engine's finest tick, and the longest run |
  | node and jammer `x`, `y` | `±100 000` m | far past any range the format expresses; keeps distances finite |
  | `radio.tx_power_dbm`, `jammers[].power_dbm` | `[-50, 60]` dBm | |
  | `radio.max_range_m` | `(0, 400 000]` m | |
  | `radio.freq_hz` | `[1e3, 1e12]` Hz | |
  | `radio.capture_db` | `[0, 60]` dB | |
  | `radio.noise_sigma_db` | `[0, 30]` dB | |
  | `radio.delivery_steepness` | `(0, 10]` /dB | |
  | `duration_s` | `(0, 600]` s | |
  | `jammers[].off_s` | after `on_s`, or `null` | |

  Every number must also be finite, and names must be unique and non-empty.
- **The label.** "Sandbox — the real router over a simplified radio model.
  For measured results see the lab; to run this design at full fidelity,
  export it." Visible on the page, not in a footnote.

### 3.5 CSP

`www/_headers` today: `script-src 'self'; connect-src 'none'`. Two changes:

- `script-src 'self' 'wasm-unsafe-eval'`: required to compile any
  WebAssembly. It allows wasm compilation only, not JS `eval`.
- The `.wasm` must be loaded. Either `connect-src 'self'` (fetch +
  `instantiateStreaming`, served compressed by Cloudflare), or keep
  `connect-src 'none'` and embed the module as base64 in a script, as
  `data.js` does for the lab's results (+33% size, no streaming compile).
  §9 asks which. The recommendation is `connect-src 'self'`: the origin
  serves nothing but static files, so same-origin fetch exposes nothing new.

Workers fall back to `script-src` for `worker-src` under `default-src
'none'`, so `'self'` already admits the worker.

Cloudflare's `_headers` applies every matching rule, and two CSP headers are
*intersected* by the browser, so the policy cannot be loosened for
`/sim/sandbox/*` alone by adding a path rule. The change is site-wide. That is
acceptable for the two directives above. It is recorded here so nobody
"scopes it to one path" and finds it did nothing.

### 3.6 Build and deploy

- `just sandbox-wasm`: `cargo build -p wayfinder-sandbox --target
  wasm32-unknown-unknown --release`, then `wasm-bindgen --target web` and
  `wasm-opt -Oz`. The devShell already provides both, pinned
  (`wasm-bindgen-cli_0_2_126`, `binaryen`), for `bins/wayfinder-web`.
- `scripts/build-site.sh` copies the output into `dist/site/sim/sandbox/` and
  fails if it is missing, as it already does for any required file.
- The `site` workflow currently enters the devShell only to regenerate stale
  results. It will need it on every run (or a `nix build` of the wasm output),
  and must trigger on changes under the router crates and
  `libs/wayfinder-sandbox`, not only `www/`. Otherwise a router fix would
  never reach the sandbox.
- Size budget: **≤ 600 KB gzipped** for the module. The router `rlib` alone
  is 0.6 MB before LTO and `wasm-opt`. Measure it in phase 1. If it
  overshoots, `trace!` callsites are the known first lever (design 37: they
  are most of the routing core's flash on the boards).
- `wayfinder-sandbox` joins the root workspace, so `cargo nextest run
  --workspace` covers the engine on the host. CI adds the wasm32 build to the
  job that already builds `wayfinder-web`'s hydrate half.

### 3.7 Signed runs and attacker radios (wf-gm02)

Added after v1 for the attack game (`benj2468/wayfinder-game`), which runs
its matches on this engine and lets players' bots transmit. Four decisions:

- **A signed run is a constructor, not part of the scenario format.**
  `Engine::signed(scenario, secret)` takes a 32-byte match secret beside the
  scenario. Whoever holds the secret can sign as any node, and the game's
  server must keep it while the scenario file is public, so the file cannot
  carry it. The scenario format, the Python loader and the parity scenes are
  unchanged by it.
- **Every key comes from the secret, never from the seed or `Rng`.** The mesh
  root, each node's seed and each boot's session entropy are two
  `frame_tag` calls over the secret, under one label per use
  (`src/credentials.rs`). Session entropy is keyed by node and boot number,
  and every kill-and-revive or reboot takes a boot number no earlier life of
  that node used, so no two lives repeat challenge nonces (design 51's
  property). Changing only the seed changes no key.
- **Attackers are engine calls, not scenario entries.** `add_attacker`,
  `move_attacker`, `attacker_send`, `attacker_jam` and `take_heard` give a
  radio with no router that hears, moves, jams and sends any bytes, between
  two `run_until` calls. A bot drives them; a scenario does not describe them.
  A jam must last at least 1 µs: a jam of no time would leave the radio free
  and still count against every reception on the air.
- **A listener must not perturb the run.** An attacker that only listens
  leaves every node's delivery and every random draw exactly as they were, so
  a bot's observations never change what it observes.

No scene compares a signed run between the two engines yet. Python's
`security.py` derives its identities differently (by node name from a root
seed), which a banded comparison does not need to match, but its parity
harness does not enrol nodes. That is wf-doq2.

## 4. Phasing

Each phase ships on its own and is useful on its own.

1. **Engine, host-only.** `libs/wayfinder-sandbox` with the scenario format,
   event loop, channel, medium, streams and events. Test-first: convergence on
   a line of three, delivery across a grid, reroute after a kill, a reboot
   relearning routes, capture vs. a weaker collider, half-duplex loss, jammer
   footprint, seed determinism. Measure the wasm size here.
2. **Parity.** `wayfinder_sim.sandbox.load` plus a CI test that runs the same
   scenario file through both engines (§5).
3. **Read-only page.** Worker + bindings + `/sim/sandbox/` with presets, play
   controls, live view and charts. No editing yet. The CSP change lands here.
4. **Editor and sharing.** Place/drag/delete, jammers, events, URL fragment,
   export.
5. **Lab integration.** `<slug>.scenario.json` from lab scenarios that fit,
   and an "Open in sandbox" link on their sections.

v2 candidates, in likely order: waypoint mobility, LoRa PHY and duty cycle,
mesh authentication (a "captured radio" preset), terrain from a heightmap.

## 5. Correctness argument: keeping the two engines honest

The risk in a second engine is drift: the sandbox showing behaviour the full
simulator, or the real network, would not. Three guards:

- **The router is shared, not modelled.** Routing decisions, timers, path
  ageing and every bug fix come from the same crates in both engines. Only the
  *world* is reimplemented: radio, airtime, collisions, clock.
- **Parity test in CI.** The failover preset runs in both engines over 10
  seeds. Tolerances are deliberately coarse, because the PRNG streams differ:
  steady-state delivery within ±3 points, median reroute time within ±25%, and
  the same qualitative outcome (reroutes / does not). A port mistake in path
  loss or capture shows up as a gross difference, which is what this catches.
  A second parity case covers a jammer on the gateway.
- **Ported models cite their source.** Each Rust model names the Python
  function it ports (`FreeSpacePathLoss.evaluate`, `Medium`'s capture rule),
  and the Python side gets a matching comment. A change to one is visibly a
  change to the pair.

Edge cases the engine must handle without panicking in a visitor's tab: zero
nodes, a stream whose endpoints are the same node, a node with no neighbours,
every node killed, a jammer on top of a node, events after `duration_s`
(ignored), and NaN or ∞ in a hand-edited fragment (rejected at validation).
`Engine::new` validates; nothing after it may panic. A panic in wasm aborts
the worker, and the page shows "this design could not run" with the reason.

## 6. Security considerations

- **No new trust boundary on the server.** The page is static. The sandbox
  sends nothing anywhere.
- **Untrusted input is the fragment.** A shared link is attacker-chosen JSON.
  It is parsed with `serde_json` into typed structs, bounded by the §3.4
  limits *before* the engine allocates anything, and never interpolated into
  the DOM as HTML (`textContent` only, as `lab.js` already does).
- **CSP.** `'wasm-unsafe-eval'` admits wasm compilation, not script `eval`;
  `connect-src 'self'` admits same-origin fetch of static files. Both are
  narrower than anything a typical page ships. `default-src 'none'` and
  `frame-ancestors 'none'` are unchanged.
- **Denial of service is local only.** The worst a malicious fragment can do
  is a slow run in the visitor's own worker, inside the limits, which the
  visitor can stop.

## 7. Observability

A sandbox run *is* an observability surface. It shows what the router exposes
through the same accessors the management API uses. If the sandbox wants a
signal the router does not expose (say, "time since this route last changed"),
the rule from the root `CLAUDE.md` applies: add it to `CentralRouter`, with
the `add-metric` skill, so a real node gets it too. Never compute it only in
the engine.

## 8. Alternatives considered

- **Pyodide: run the existing Python simulator in the browser.** Maximum
  reuse and no parity problem. Rejected for v1: about 10 MB of Python runtime
  before the first frame, `wayfinder-py` would need a PyO3 build for
  Emscripten (a second wasm toolchain beside the one the devShell already
  pins), and SimPy in Pyodide runs one to two orders of magnitude slower than
  native, at odds with live 100× playback. Worth revisiting only if the
  sandbox ever needs terrain or orbits at full fidelity.
- **Router in wasm, engine in JavaScript.** Rejected. The engine would be
  untested code in a language the repo does not test, and every router frame
  would cross the JS ↔ wasm boundary (thousands per simulated second).
- **Run simulations server-side.** Rejected. It needs a backend to pay for,
  rate-limit and secure, and opens `connect-src` to an API. The site's whole
  posture is that it is static.
- **A scripted animation (like the landing page's hero).** Rejected. It would
  show what we *say* the router does. The point is to show what it *does*.
- **Reuse `wayfinder-test`'s `Switch` simulator.** Considered: it already
  drives `TestRouter`s over the tick driver on a virtual clock. But it models
  an ideal switch, with no airtime, collisions, jammers or distance. That is
  right for routing tests and wrong for a radio sandbox. Bolting a radio model
  onto a test harness would serve neither well. The sandbox may borrow its
  scaffolding.

## 9. Open decisions

Decided on approval:

1. **Loading the wasm:** `connect-src 'self'` + streaming compile, not a
   base64 embed.
2. **Where it lives:** `/sim/sandbox/`, its own page, so the lab stays a fast
   read.
3. **Nav placement:** a "Try it" button in the lab hero first. The landing
   page's nav gets a link once phase 4 (the editor) ships, so the first thing
   a visitor from the front page meets is a sandbox they can design in.

Decided in phase 1 (#254):

5. **Phase 1 does not include `LoRaPhy` time-on-air** (nor the duty cycle).
   Phase 1's airtime is `8 n / bitrate_bps` on one fixed-rate medium, which is
   every story the phase 3 presets tell. `LoRaPhy` is a self-contained addition
   to the engine's `Medium` (one more airtime function, plus a `radio` field the
   format and the Python loader would both grow), so it belongs with the
   "crowded LoRa" preset that needs it, not ahead of it, where it would widen
   the format phase 2's parity test has to cover without a scenario using it.

Decided in phase 3 (wf-250), where the page departs from §3.4:

7. **The second chart is all frames/s per node, not control frames/s.** The
   snapshot's only per-node transmit counter is `NodeView.tx_frames`, which
   counts every frame the node put on the air. Splitting out control frames
   needs a per-kind counter in the engine (and, by §7's rule, one the router
   exposes), which is more than a read-only page should carry. In the presets
   the streams are a few packets a second against a mesh's OGM flood, so the
   chart still reads as control load; it is labelled "frames sent per
   second" so it claims no more than it measures.
8. **Three presets, no "Blank".** A blank field with no editor is an empty
   page with a Run button. "Blank" ships with the editor in phase 4, where it
   is the starting point for designing a scenario.
9. **The jammer footprint is the nodes losing receptions, not a drawn
   circle.** The radio model has no range circle for a jammer: whether it
   costs a reception depends on the wanted signal and the capture margin. A
   node is marked jammed while its `jammed` counter rose within the charts'
   trailing 2 s of virtual time (`createJamWatch` in `www/sim/sandbox/
   model.js`), so the footprint is a property of the run and not of the
   playback speed or the frame rate.

Decided in phase 4's first PR (wf-251: sharing and export, before the editor):

10. **A share link is checked in two places.** The page (`www/sim/sandbox/
    share.js`) refuses a fragment longer than 16 384 characters before
    decoding it, stops inflating past 64 KiB (a short link can otherwise
    inflate to anything), decodes UTF-8 strictly, and requires a JSON object
    with `schema: 1`. Everything else is `Scenario::validate`, unchanged. A
    scenario at every §3.4 limit (64 nodes, 8 jammers, 8 streams, 256 events,
    random coordinates) is about 14 KB of JSON and a 3.5 KB link, so neither
    cap refuses a valid scenario. The 12-node grid's link is 431 characters.
11. **A link the page cannot open falls back, with the reason.** Either
    check's refusal opens the default preset and shows why ("duration_s 6000
    must be between 0 and 600"); the address bar is cleared so the URL never
    names a scenario that is not on screen. Picking a preset clears it too.
12. **Share and Export carry the seed on screen.** Both write the chosen seed
    into the scenario's `seed`, so a link replays the run its sender saw. The
    export is named `<slug>-seed-<n>.scenario.json` (`shared` for a scenario
    from a link, since its names are not the page's to put in a file name).
    Clipboard access can fail (an unfocused tab); the link is then left in the
    address bar and the page says so.

Decided in phase 4's second PR (wf-251: placing, moving and deleting nodes
and jammers; streams and the kill/revive popover are the next one):

13. **Every edit restarts the run.** The engine has no edit-in-place, and a
    run is a function of its scenario and seed, so the run on screen after an
    edit is the one Share or Export would replay. The page says so beside the
    tools. The edit logic is DOM-free (`www/sim/sandbox/edit.js`, tested under
    node in `edit.test.mjs`): every edit returns a new scenario inside
    `Scenario::validate`'s bounds, or a refusal the page shows.
14. **Blank is a menu entry, not a preset file.** It is the default preset's
    radio, router, length and seed with nothing on the field. The files under
    `presets/` are each a story the Rust and Python preset tests check; an
    empty field tells none, so it is built in the page.
15. **A placed jammer is 20 dBm and on for the whole run.** That is the
    jam-the-gateway preset's power against the presets' 24 dBm radios. Its
    on/off times come with the popover in the next PR.
16. **Deleting a node deletes the streams and events that name it,** since
    the engine refuses a scenario naming a node it does not have; the page
    says what else went ("Deleted n12, and the 2 events that named it.").
17. **The view keeps its frame across edits** while every mark still fits in
    it, so the field does not slide under the pointer after each placement;
    dragging a mark out of the view re-fits it. A field is at least one radio
    range (`max_range_m`) across on each axis, so a lone node leaves room to
    place the next one within reach. That widens only the line-of-relays
    preset's view (it was 80 px tall, a line with no room above or below it);
    the grids are wider than one range already. An empty field is 2.5 ranges
    across, so the first node's hover range ring fits in the view.

Decided in phase 4's third PR (wf-251: streams, events and jammer times):

18. **The popover is an inspector panel under the field, not a floating
    box.** A click (a press without a move) on a node or a jammer with the
    Move tool opens it; Close or Escape shuts it. A panel in the page flow
    keeps its form controls reachable by keyboard and screen reader, and
    below the field it neither covers the marks it describes nor, opening,
    slides the field under the pointer. It stays open across the edits made
    in it (each still restarts the run) and closes when its mark is deleted.
19. **A stream is drawn by clicking its source, then its destination,** with
    the Add stream tool, at the presets' 10 packets a second from 20 s (half
    the run, on a field shorter than 40 s). A stream to itself, or a second
    one with the same source and destination, is refused. Its rate and start
    are not editable on the page; Export the JSON to change them. Streams are
    removed from either end's inspector.
20. **A node takes up to 4 events in the editor.** `MAX_EVENTS` is
    `4 * MAX_NODES`; holding each node to its share keeps any field under the
    engine's total and names the node that is full. Events are kept in time
    order, a new one after any at the same instant, which is the engine's own
    tie-break. An event or a jammer time must fall inside the run
    (`[0, duration_s]`), since the engine ignores one after the end without
    saying so.
21. **The landing page's nav links the sandbox** now that the editor has
    shipped (decision 3).

Decided in phase 5 (wf-252: lab scenarios in the sandbox):

22. **The lab's scenario rides in its result, not in a `<slug>.scenario.json`
    beside it.** §3.3 said a second file. But `scripts/build-site.sh` bundles
    every `www/sim/data/*.json` into the lab's `data.js` and checks only that
    each has `schema: 1`, which a scenario file also has, so a second file
    would be drawn as a broken result. `Showcase.sandbox` holds the scenario
    instead, and `Showcase` refuses one `wayfinder_sim.sandbox.parse` refuses,
    so a published link never opens a refusal. The result's raw JSON is
    already published, so the scenario is downloadable as it is.
23. **The link is `/sim/sandbox/?lab=<slug>`, and the page fetches
    `/sim/data/<slug>.json`.** A share fragment (`#s=…`) would have needed no
    page change, but it would open as "a shared link" with no title and
    export as `shared-…`. The query is anyone's to write, so the page reads
    only a slug in the lab's own form (≤ 64 characters, no path, nothing
    percent-decoded into one) and fetches only from `/sim/data/`
    (`labSource` in `share.js`). The result is then checked as far as a share
    link is, and `Scenario::validate` does the rest. A share link in the same
    address wins, being the newer of the two.
24. **Only failover publishes one.** It is the one lab scenario on a flat,
    static field with one radio and no authentication. The others need
    terrain, mobility, LoRa airtime or a trust anchor, and a lookalike without
    them would show a different experiment under the lab's name. The
    scenario is the lab's grid, radio, schedule and stream, with the relay
    the lab killed. Two fields differ, because the engines differ. The lab's
    link has no airtime, so the sandbox gets the 10 Mb/s medium. And the
    sandbox draws its own random numbers, so the lab's seed would name a
    different run, one where the stream may not cross n12 at the kill at
    all. The scenario therefore runs on `failover.SANDBOX_SEED` (8). That is
    the seed `libs/wayfinder-sandbox/tests/presets.rs` pins the story to. The page
    says the run differs in detail from the lab's.
25. **The published scenario is the "Kill a relay" preset, so one is pinned
    to the other.** With the seed settled as in item 24, `failover.json`'s
    `sandbox` and `presets/kill-a-relay.json` are the same document.
    `test_sandbox_presets.py` asserts the preset equals the published
    scenario, and the published scenario equals `sandbox_scenario`. Neither
    copy can drift without a red test.

    That also means the export mechanism (items 22–23) carries nothing the
    page's default preset does not already show. **This one is Ben's
    decision** (wf-252 asks for the export), so here are both options:

    - **A. Link the preset.** The failover section's button opens
      `/sim/sandbox/`, whose default is "Kill a relay". `Showcase.sandbox`,
      `sandbox_scenario`, `labSource`/`labScenario` and the `?lab=` fetch
      all go: about 280 lines, and the one path where a URL parameter
      drives a fetch. What is lost is the "From the lab" title and a
      scenario that would follow the lab's victim if a router change moved
      it. Item 24 shows that second property buys nothing, because the
      lab's victim says nothing about the sandbox's path.
    - **B. Keep the export (this PR).** It is the general mechanism, ready
      for a second lab scenario that fits the format. By item 24 there is
      no second one in sight: each of the others needs terrain, mobility,
      LoRa airtime or a trust anchor first.

    **Recommendation: A.** The mechanism has one user, and that user's
    scenario is already shipped as the preset. If a second scenario ever
    fits, B is a small rebuild from this PR's history. This PR builds B
    because the bean asks for it. If Ben picks A, the follow-up removes the
    mechanism and keeps the button.

For the implementing session:

4. `wasm-bindgen` glue vs. a hand-written `extern "C"` ABI over linear
   memory. `wasm-bindgen` is already pinned in the devShell and is the default.
   Switch only if its generated JS fights the CSP. (Phase 3: phase 1 only
   checks the crate builds for `wasm32-unknown-unknown`.)
6. Exact parity tolerances, once the first numbers are in (phase 2).

## 10. Key file map for the implementer

- `libs/wayfinder-tick-driver/src/lib.rs`: the `Driver` the engine owns, one
  per node (`new`, `push_rx`, `tick`, `poll_egress`, `queue_local_send`,
  `poll_local`, `router`).
- `libs/wayfinder-py/src/driver.rs`: how the Python side constructs and
  queries a `Driver` (config, MAC derivation, `originator_table`,
  `link_quality_records`). The engine's construction should match it.
- `sim/src/wayfinder_sim/scenario.py`: the engine being mirrored. Tick
  cadence (`_TICK_INTERVAL_DIVISOR`, `:55`), `_tick_node` (`:1250`), frame
  delivery and `_push_rx` (`:1542`), `fail_node` (`:790`).
- `sim/src/wayfinder_sim/channel.py`: `FreeSpacePathLoss` (`:118`).
- `sim/src/wayfinder_sim/medium.py`: `Medium`, `FixedRate`, `LoRaPhy`,
  capture and half-duplex.
- `sim/src/wayfinder_sim/interference.py`: `Jammer`, `sum_dbm`.
- `sim/src/wayfinder_sim/traffic.py`: `Flow`, payload encoding.
- `sim/scenarios/failover.py`: the default preset and the parity case.
- `sim/src/wayfinder_sim/showcase.py`: `Setup` positions, the source of
  lab → sandbox presets.
- `www/_headers`: the CSP change (§3.5).
- `www/sim/lab.js`, `www/sim/lab.css`: chart code and tokens to reuse.
- `www/sim/sandbox/`: the page. `model.js` (what is drawn), `share.js` (links
  and export), `edit.js` (what an edit does) are DOM-free and tested under
  node from `libs/wayfinder-sandbox/web/`; `sandbox.js` is the DOM half.
- `scripts/build-site.sh`, `.github/workflows/site.yml`, `justfile`: the
  wasm build step and the site job's triggers (§3.6).
- `flake.nix` (~`:500`): the pinned `wasm-bindgen-cli` and `binaryen`.
