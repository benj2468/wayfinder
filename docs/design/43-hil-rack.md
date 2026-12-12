# Design: a hardware-in-the-loop rack that runs itself

**Status:** proposed. Builds on design 21 (`docs/design/21-hardware-in-the-loop-tests.md`),
whose Tier B harness (`libs/wayfinder-hil`) is on `main` and today runs only
when someone sits at a desk with boards plugged in and types `just hil`.

Design 21 §4.6 wrote down what a self-hosted runner would need "so standing one
up later is not a research project". This is that later: a physical rack, the
machine that drives it, where its builds come from, and the workflow that ties
them to GitHub. It also picks up the three gaps design 21 left open
because they needed hardware the desk did not have — switchable power (§6.2),
a second node (§12, test 4), and a Linux node beside the boards.

## 1. Scope

**In play:**

- **The rack** — what goes on which shelf, and how it is wired (§4.1).
- **`nix/machines/hil-rig`** (new) — the Raspberry Pi's NixOS system: udev
  rules, the GitHub runner service, Tailscale, `uhubctl`, and a substitute-only
  Nix that reads the R2 binary cache and never builds (§4.3).
- **`libs/wayfinder-hil`** — three additions, each its own MR: per-port power in
  the inventory (§4.5), a host-node kind for the NanoPi (§4.6), and running
  from prebuilt images instead of building firmware mid-test (§4.4).
- **`nix/default.nix`** — the firmware images and the HIL test archive as Nix
  derivations, so the rig substitutes them instead of compiling (§4.4).
- **`.github/workflows/hil.yml`** (new) — the hardware workflow, including the
  hosted aarch64 job that builds what the rig runs and pushes it to R2 (§4.7).

**Explicitly not touched:**

- **`ci.yml` and `ci-ok`.** The hardware workflow gates nothing (design 21 §4.6,
  unchanged): a merge never waits on a rig in someone's house.
- **The boards' firmware.** Design 21 §6.3 holds — a test that needs a firmware
  change is a different MR.
- **The management port's lack of authorization (#59).** §6 records how the
  rig's network position interacts with it; deciding it is #59's job.

## 2. Motivation

Design 21's harness works, and its §12 records what the first bench session
found: a test passing vacuously, stale firmware on a board, two harness bugs
"of the kind only a bench finds", and a real firmware bug (#60). Every one of
those was invisible until a board was attached.

That is also the problem. A tier that runs only when a person remembers to
attach boards runs rarely, and design 21 §6.4's warning applies in time as well
as in reliability: a regression that lands on a Tuesday and is found at the next
bench session three weeks later is found by bisecting, not by a red check. The
harness is ready to run unattended; nothing is attached to it.

Three of design 21's deferrals are hardware-shaped and this rack supplies the
hardware:

| design 21 | gap | what closes it |
|---|---|---|
| §6.2 | reboot means probe reset, not power cut | per-port switched hub (§4.5) |
| §12, test 4 | needs a second node | the dongle and WL55 beside the DK; the NanoPi |
| §4.6 | no runner | the Pi as a self-hosted runner (§4.3, §4.7) |

And one gap design 21 did not have to face, because nothing in the mesh ran
Linux on the bench: **the Linux node path is untested on hardware.**
`StdBleLink` has never exchanged a frame with `NrfBleLink` over the air, and
the static musl build (PR #240) has never run on the board it was made for.

## 3. Goals and non-goals

**Goals**

1. The HIL suite runs nightly against `main` and on demand against any branch,
   with no person present.
2. Nothing on the rig is reachable from the internet. It makes only outbound
   connections (GitHub, the Nix caches, the tailnet).
3. The Pi never builds. Everything it runs — the test archive, the firmware
   and its own system — is built by CI and substituted from the R2 cache.
4. A rig fault is distinguishable from a test failure (design 21 §6.4).
5. A board is recoverable without a person: power-cycle, reflash, retry once.
6. The rack is rebuildable from this repo: the Pi's system is a NixOS
   configuration, the wiring is in `hil.toml`, the parts are in §4.1.

**Non-goals**

- **Gating merges.** As design 21: a required check on a home rig fails for
  reasons nobody can see from the PR.
- **Running on pull requests.** §6.1 — this is a public repository.
- **RF characterisation.** Attenuators, a splitter and a GPS reference are
  listed in §4.1 as Phase 3, and their tests (design 21 §5 tests 9 and 11) are
  left to a follow-up design that has measured what the bench sees first.

## 4. Design

```mermaid
flowchart LR
  GH[GitHub Actions] -- "job (outbound long-poll)" --> PI[Raspberry Pi<br/>runner + rig host]
  GH -- "build job" --> ARM[hosted aarch64 runner]
  ARM -- "nix copy (signed)" --> R2[(R2 binary cache)]
  R2 -- "substitute only" --> PI
  subgraph rack [rack, home LAN]
    PI -- USB --> HUB[7-port switched hub]
    HUB --> DK[nRF52840 DK<br/>J-Link + mgmt]
    HUB --> DONGLE[nRF52840 dongle]
    HUB --> WL55[NUCLEO-WL55JC<br/>STLINK + VCP]
    HUB --> RYLR[RYLR998<br/>via 3.3 V UART]
    PI -- "Ethernet / LAN" --> NANO[NanoPi NEO3 Plus<br/>wayfinder-tap, static]
    NANO -- USB --> RYLR2[RYLR998 #2]
    NANO -- USB --> BT[BT adapter]
  end
```

Three machines, three jobs, and the split is driven by one fact: **a HIL test
has to run on the machine the boards are plugged into.** The harness opens
`/dev/ttyACM*` and invokes `probe-rs` locally, and a board re-enumerates on
every reset. Everything else — building, scheduling, reporting — can live
elsewhere.

- **The Pi** holds the USB devices and runs the tests. It is the GitHub runner.
- **A GitHub-hosted `ubuntu-24.04-arm` runner** builds, and pushes to the R2
  binary cache `ci.yml` already uses (`.github/actions/nix-cache-push`). It is
  aarch64 like the Pi, so what it builds runs on the Pi as-is.
- **The NanoPi** is a device under test, not infrastructure: a Linux mesh node
  running the static `wayfinder-tap`.

### 4.1 The rack

A DeskPi RackMate T0 Plus: 10-inch, 4U. One job per unit, heavy things low.

| U | contents | mounting |
|---|---|---|
| 1 | Raspberry Pi (cased), NanoPi (cased) | vented 1U shelf, 3M Dual Lock |
| 2 | 7-port switched USB hub and its PSU | vented 1U shelf, Dual Lock, ports facing front |
| 3 | DK, WL55, RYLR998 + its UART adapter | 35 mm DIN rail (4-inch pieces) on a shelf, PCB carriers |
| 4 | power strip / 10-inch PDU | — |

Rules that matter more than the brackets:

- **Front-edge boards.** The DK's and WL55's reset and boot buttons stay
  reachable; a rig that needs a screwdriver to recover is a rig left broken.
- **The dongle on a short extension**, not in a hub port: strain, and antenna
  clearance from the other radios.
- **LoRa transmit power at its floor.** Radios centimetres apart in a metal box
  hear each other far too well and can saturate a receiver. Every node hears
  every other; that is the single-segment topology §5's tests assume.
- **Every cable labelled with its `hil.toml` role.**

**Parts.** The shopping list is kept as a checklist outside the repo. What the
design depends on:

- **A hub with per-port power switching that `uhubctl` supports.** The Pi's own
  ports are useless for this: on a Pi 3 all four switch together, and they sit
  on the same internal hub chip as the Ethernet controller, so cutting their
  power cuts the Pi's own network. The harness must never be pointed at the
  Pi's internal hub; the external hub is where per-port power comes from. Verify on arrival:
  `uhubctl` must report `ppps`, and `uhubctl -l <loc> -p <n> -a cycle` must
  drop and restore the board on that port. A hub that reports `ganged` goes
  back.
- **A 3.3 V USB-UART adapter** per RYLR998; the module is not 5 V tolerant.
- **Phase 3, deferred:** SMA attenuators, cables, a splitter, a keystone panel
  to bring SMA to the front, and a u-blox GPS with PPS for design 20's drift
  measurement.

### 4.2 Power

| device | supply | switchable by the harness |
|---|---|---|
| Pi 3 | its own 5.1 V / 2.5 A micro-USB PSU | no — it is the harness |
| hub | its own PSU | no |
| DK, dongle, WL55 | hub ports | **yes**, per port |
| RYLR998 (+ adapter) | hub port | yes |
| NanoPi | its own PSU | no, in phase 1 — §4.6 |

The Pi 3 shares about 1.2 A across its own USB ports, less than the DK and
the WL55 can draw together through their debug probes, so no board is plugged
into the Pi directly: everything goes through the powered hub, and the Pi
carries one upstream cable. An undersized Pi supply shows up as undervoltage
resets mid-run, which the rig-health step would report as a flaky rig.

The NanoPi stays on its own supply at first. A hub port's budget is shared
with three boards, and the NanoPi under load is the one device likely to brown
the others out. Power-cycling it is a phase-2 question with a measured answer.

### 4.3 The Pi: a NixOS machine in this repo

`nix/machines/hil-rig/`, following the pattern of the other machines under
`nix/machines/` (though built as an SD-card image, not through
`mkWayfinderSystem`'s installer ISO), so the rig is rebuilt from the repo
rather than remembered. It carries:

- **`services.github-runners.hil`** — the runner, as a dedicated `hil` user,
  labels `[self-hosted, hardware]`. It long-polls GitHub over outbound HTTPS, so
  it needs no inbound port and works behind NAT (goal 2).
- **udev rules** giving the `hil` group the probe USB nodes, `/dev/ttyACM*`,
  `/dev/ttyUSB*` (the RYLR998's UART adapter) and the hub's USB device node
  (what `uhubctl` writes). Design 21 §4.6: the CDC-ACM half is the one people
  forget. With these, nothing in a job needs root.
- **Substitute-only Nix**: `max-jobs = 0` and no `nix.buildMachines`, so a
  path missing from the cache is an error, never a build on the Pi (goal 3).
  Substituters are `cache.nixos.org` and the R2 cache, with its public key
  trusted. R2 reads are authenticated (`.github/actions/nix`), so the Pi holds a
  read-only R2 token, given to `nix-daemon` through its environment and never
  readable by the `hil` user.
- **Tailscale**, for an operator's SSH. Tailscale SSH or a key-only `sshd` bound
  to the tailnet interface; no `sshd` on the LAN.
- **`uhubctl`, `probe-rs`, `nrfutil`** on the `hil` user's path.

**The Pi is a Raspberry Pi 3.** Its Cortex-A53 runs aarch64, and nixpkgs'
generic `sd-image-aarch64` supports it with the mainline kernel, so NixOS needs
no community flake and the hosted runner's aarch64 output runs on it unchanged. Three
limits shape the rest of this design:

- **1 GB of RAM.** Enough to run the runner, `probe-rs` and a nextest archive;
  not enough to compile the workspace, which would be killed by the OOM killer
  before it finished. So the Pi never compiling (§4.4) is a requirement from
  phase 1, not an optimisation, and `zramSwap` is on to give a `nix` evaluation
  some headroom.
- **One USB 2.0 bus, shared with Ethernet.** The Pi 3's Ethernet is a USB
  device on the same 480 Mbit/s link as every board. Serial and probe traffic
  are far below that; substituting closures from R2 competes with them, so
  substitution happens in the build step, before anything is flashed.
- **A microSD card holds everything** — the system, the Nix store and the
  runner's work directory. It is a high-endurance card, the runner is ephemeral
  so its work directory does not grow, and `nix.gc` runs weekly so the store
  does not either.

**Updating the Pi's own system never builds on it either.** CI builds
`nixosConfigurations.hil-rig.config.system.build.toplevel` (§4.7) and the Pi
takes it from there, one of two ways:

- **By hand.** `nix copy --to ssh://<rig> <toplevel>` from any machine that has
  the closure (or that substitutes it from R2), then on the Pi
  `nix-env -p /nix/var/nix/profiles/system --set <toplevel>` and
  `<toplevel>/bin/switch-to-configuration switch`. This is the phase 1 path and
  the bootstrap for the other.
- **comin**, following `main`. It evaluates the `hil-rig` configuration at each
  new commit and realises the toplevel, which `max-jobs = 0` makes a pure
  substitution from R2; a commit whose toplevel is not cached yet fails and is
  retried, never built. Evaluating a NixOS configuration is the heaviest thing
  the Pi does, and is what `zramSwap` is for.

### 4.4 The Pi never compiles: images and tests come from the cache

Two things the harness compiles today, and the Pi should do neither:

1. **The test binaries.** `just hil` is `cargo nextest run`, which compiles the
   workspace.
2. **Firmware, mid-test.** `firmware::build_example` (`libs/wayfinder-hil/src/firmware.rs`)
   shells out to `cargo` in a board's directory, because `reyax_interop`'s echo
   image takes the rig's radio frequency at build time.

Both become Nix derivations, built by the workflow's `build` job on a hosted
aarch64 runner, pushed to R2, and substituted by the Pi:

- **`.#wayfinder-hil-archive`** — a crane derivation running
  `cargo nextest archive -p wayfinder-hil`, output a single archive. The job
  runs it with `cargo-nextest nextest run --archive-file … --run-ignored all`.
  It does not need `cargo` to *run* the archive, only a checkout at
  `--workspace-remap` (§9.1).
- **`.#firmware-<board>`** — each board's release ELF, built with crane and the
  fenix embedded target, as `wayfinder-tap-static` is built in PR #240. The
  board crates are separate Cargo workspaces, so each is its own derivation.
- **Inventory-dependent images** (the echo firmware's frequency) become
  parameterised derivations — `firmware-wl55-echo { frequencyHz = …; }` — with
  the frequency coming from the workflow, not from parsing `hil.toml` in Nix.

The harness then reads images from `WAYFINDER_HIL_FIRMWARE` and refuses to
build when it is set. On a desk, with it unset, `build_example` keeps working
exactly as today.

The directory is keyed by board crate and example, not by board kind: the one
image a test asks for today is an example (the WL55's echo firmware), which a
board kind alone cannot name, and the crate directory and example name are
exactly what `build_example` already takes. So the layout is
`<board crate>/<example>` for the ELF (`wayfinder-wl55jc/hil_reyax_echo`), beside
`<board crate>/<example>.env`: the build inputs it was built with, one
`KEY=VALUE` per line (`WAYFINDER_LORA_FREQUENCY_HZ=868100000`). The harness
refuses an image whose recorded inputs differ from what the test asks for, or
that has no record. Without that check an echo image built for the wrong band
flashes, never answers, and fails as though the radio were broken. Set but
empty, the variable is an error too, never a quiet fall-back to building.

This is also what makes a run reproducible: the job records the store paths of
the archive and every image it flashed, and that set *is* the run.

### 4.5 Switched power in the inventory

```toml
[[board]]
role  = "alpha"
kind  = "nrf52840-dk"
probe = "001050288335"
usb   = "F4CE3684A1B2"
power = { hub = "1-1.4", port = 2 }   # new, optional
```

`Board::power_cycle()` runs `uhubctl -l <hub> -p <port> -a cycle` and then waits
for the management port to reappear (the same readiness `Node::attach` already
defines: a successful `GetNodeInfo`, not a successful `open`).

- **Absent `power` is a skip** for a test that needs a power cut, never a
  fallback to reset — design 21 §6.2's point is that the two are different
  experiments, and silently substituting one for the other would make a power
  test pass vacuously on a rig without a hub.
- **The hub location is a uhubctl location, not a guess.** A 7-port hub is
  usually two 4-port chips chained inside, and shows up as two hubs (`1-1` and
  `1-1.4`); `just hil-list` prints the mapping so an operator copies it rather
  than deriving it.

What this unlocks: design 21 §5 test 3 under a real power cut, the durable
store's A/B ping-pong across power loss, and goal 5 — a board that stops
answering is power-cycled once before the run is declared failed.

### 4.6 The NanoPi: a host node in the inventory

`Node` today is a client bound to a board's USB serial port. The NanoPi is
reached over its management API's TLS listener on the LAN, so the inventory
gains a second kind:

```toml
[[host]]
role     = "gateway"
address  = "192.168.1.40:7700"   # the NanoPi's mgmt listener
deploy   = "hil@nanopi"          # ssh target for installing the binary
```

- **Attach** is `Client::connect_tls`, authenticated the way any management
  client is. The rig's identity seed is a secret on the Pi, provisioned once and
  never in the repo (design 21 §7.2).
- **Deploying** the binary under test is `scp` of `.#wayfinder-tap-static` plus
  an OpenRC restart. That is installing software, which is an operator-side act;
  **everything the node holds after it starts goes over RPC** (`SetAuth`,
  `SetConfig`), per the root `CLAUDE.md` rule. The deploy step must not grow
  into writing seeds or certificates into the NanoPi's filesystem.
- **Restart** in phase 1 is the init script over SSH. Power-cycling the NanoPi
  waits on §4.2's measurement.

What this unlocks: BLE interop between `StdBleLink` (NanoPi, USB adapter,
BlueZ) and `NrfBleLink` (DK); a LoRa path from a Linux node to the WL55; the
static musl binary running on the board it was built for; and `adjtimex`
answering on a real NTP-disciplined kernel, which PR #240 could only reason
about.

### 4.7 The workflow

`.github/workflows/hil.yml`, separate from `ci.yml` so nothing in `ci.yml` can
`needs:` it by accident:

```yaml
on:
  workflow_dispatch:
    inputs:
      ref: { description: Branch or commit to test, default: main }
  schedule:
    - cron: "17 3 * * *"        # nightly, against main
concurrency:
  group: hil                    # one rig; queue, never cancel a run mid-flash
  cancel-in-progress: false
jobs:
  build:
    runs-on: ubuntu-24.04-arm   # GitHub-hosted, aarch64 like the Pi
    permissions: { contents: read }
    # .github/actions/nix, build, then .github/actions/nix-cache-push
  hil:
    needs: build
    runs-on: [self-hosted, hardware]
    timeout-minutes: 60
    permissions: { contents: read }
```

The `build` job builds `.#wayfinder-hil-archive`, `.#firmware-*` and the
`hil-rig` toplevel at the requested ref and pushes them to R2, with the same
secrets `ci.yml`'s Nix jobs use. The `hil` job's steps, in order:

1. **Rig health.** `every_inventoried_board_answers` on its own: every `[[board]]`
   and every `[[host]]` answers `GetNodeInfo`. A failure here
   ends the job as **rig unhealthy** — a distinct job-summary heading and exit
   path — and no test runs (goal 4). A rig fault is never reported as a test
   failure.
2. **Substitute.** `nix build --max-jobs 0 .#wayfinder-hil-archive .#firmware-*`
   at the requested ref. Everything comes from R2; a miss fails the step, and
   nothing falls back to compiling.
3. **Flash** each board from the built images.
4. **Run** the archive. Design 21's nextest group still serialises board access.
5. **Recover once.** A test that fails because its board stopped answering
   power-cycles that board and reruns *that test* once, and the summary says it
   did. A pass on retry is reported as a flake, not a pass — design 21 §6.4's
   re-run culture is exactly what an automatic retry could hide.
6. **Report.** Job summary (pass, fail, skip with reasons, flakes), the
   diagnostic bundles from `Node::with_diagnostics` as artifacts, and the store
   paths of everything flashed.

**Steps 1 and 6 are `hil-report`** (`libs/wayfinder-hil/src/report.rs`).
nextest's exit code cannot carry either verdict: a test that finds no board
prints `SKIP:` and returns `Ok`, so nextest counts it as a pass, and a pass on
a retry is a pass to nextest's exit code too. So both steps run nextest with
`--profile hil`, whose JUnit keeps a *passing* test's output
(`store-success-output`), and hand that JUnit to `hil-report`, which sorts every
test into passed, failed, skipped (with the reason it printed) or flaky:

- `hil-report health <junit>` exits 2 unless the health test passed without
  skipping. A skip means the rig has no inventory, and a missing report means
  the step proved nothing; both are the rig's fault.
- `hil-report run <junit>` exits 1 on a failure or a flake, and also on a
  **vacuous** run: one where no hardware test (a test in an integration test
  binary, not one of the library's unit tests) passed without skipping. A
  renamed role in `hil.toml` produces exactly that run, and it must not be
  green.

Both print the job summary as markdown for `$GITHUB_STEP_SUMMARY`. One
consequence for the order above: the health test ships in the archive, so the
archive's substitution (half of step 2) comes before step 1. `hil-report`
reaches the Pi the same way (goal 3): it is an output of the archive
derivation, so the Pi substitutes it with the archive and never builds it.
Each step moves its JUnit aside before the next nextest runs, so a nextest
that dies before writing a report leaves no file, and `hil-report` fails on
the missing report instead of reading the previous step's.

Nightly failures notify through GitHub's ordinary failed-scheduled-run email.

## 5. Tests this rack makes possible

Ordered by what they would catch. The first two need nothing but this design.

1. **Power-cut persistence** — design 21 §5 test 3 under `power_cycle()`, plus
   the A/B flash store surviving a cut mid-write (cut timing from the host).
2. **Two-board mesh** — design 21 §5 test 4: DK and dongle over 802.15.4, a
   route appears in each's `GetRoutingTable`.
3. **BLE interop** — NanoPi `StdBleLink` and DK `NrfBleLink` exchange OGMs.
4. **Linux-to-LoRa** — NanoPi's RYLR998 and the WL55 relay.
5. **Recovery** — wedge a board (the HardFault reproduction design 21 already
   has), assert the harness power-cycles it and reads the fault record from
   `GetLogs` on the next boot — design 21 §12's deferred "reset and re-read".
6. **Static binary on its target** — `wayfinder-tap-static --version` and a
   `GetNodeInfo` on the NanoPi, so PR #240's artifact is exercised by a test
   rather than by hand.

## 6. Security

### 6.1 A self-hosted runner on a public repository

`ci.yml`'s header already says it: a fork's PR on a self-hosted runner is
arbitrary code on that machine. On this rig that machine is on a home network
and the tailnet. So:

- **No `pull_request` or `pull_request_target` trigger, ever.** Only
  `workflow_dispatch` (requires write access to the repository) and `schedule`
  (runs `main`).
- **`workflow_dispatch` with a ref runs that ref's code** with the `hardware`
  label — so dispatching against an unreviewed branch from a collaborator is
  running their code on the rig. That is the intended use and the reason the
  trigger is write-access only; it is recorded so nobody adds a broader trigger
  believing the workflow file is the boundary.
- **The `hil` job holds no secrets and pushes nowhere.** Its reads from R2 go
  through `nix-daemon`, whose read-only token the job cannot see. The `build`
  job holds the cache's write token and signing key, on a GitHub-hosted runner,
  exactly as `ci.yml`'s Nix jobs do.
- **The `hil` user is unprivileged**: no sudo, device access through udev
  groups only. The runner is `ephemeral`, so each job starts from a fresh
  registration and work directory and nothing one job leaves behind is there
  for the next. Ephemeral re-registration needs a token on the Pi, scoped to
  registering runners on this repository. With the R2 read token, those are
  the only two secrets the rig holds.
- **Repository settings to set:** "Require approval for all outside
  collaborators" on fork workflows, as a second fence behind the triggers.

### 6.2 The rig's network position

- **The Pi is reachable on the tailnet and nowhere else.** No port-forward, no
  public listener. The runner's connection is outbound.
- **The boards' management ports are USB-only**, so #59's open port is reachable
  from the Pi's `hil` user and nobody else. That is design 21 §7.1's argument,
  unchanged: physical (here, local-user) access is already total control.
- **The NanoPi's management listener is on the LAN.** It uses TLS and the
  ordinary access tiers, so this adds nothing new — but the NanoPi should sit on
  a VLAN or at least not be port-forwarded, since a DUT runs branch builds.
- **Cache trust runs one way.** The Pi trusts whatever the cache's key signed
  and can only read. A dispatched branch can put signed paths in the cache
  through the `build` job — the same exposure `ci.yml`'s same-repository PR
  jobs already have, and builds are sandboxed.

## 7. Observability

- **Rig health is its own result** (§4.7 step 1), so "the rig is down" and "the
  code is broken" never share a red X.
- **Flakes are counted, not hidden** (§4.7 step 5). A rising flake count is the
  early warning design 21 §6.4 asks for.
- **Every run names its inputs**: the commit, the archive's store path, each
  image's store path. A failure is reproducible from those alone.

## 8. Alternatives considered

- **A bigger machine as the rig host, boards plugged into it.** Fewer machines.
  Rejected because the rig wants to sit in a rack with its hub, and a general
  machine's USB bus and uptime should not belong to a test rig. Worth
  revisiting if the Pi proves underpowered.
- **A remote builder for the Pi** (`nix.buildMachines`). Rejected: it makes the
  rig depend on another machine being up and trusting it as a build client,
  when CI already builds aarch64 and caches the result; the Pi only needs to
  read.
- **USB/IP from the Pi to a bigger machine.** Lets that machine run the tests over the network.
  Rejected: a board re-enumerates on every reset and flash, and USB/IP's
  reattach on re-enumeration is exactly the class of intermittent failure
  design 21 §6.4 exists to avoid. `probe-rs` over USB/IP also adds latency to
  every probe transaction.
- **Building on the Pi.** Simplest to wire, and not possible on this one: a
  workspace compile does not fit in a Pi 3's 1 GB (§4.3). On a bigger Pi it
  would still be rejected by goal 3 — a nightly run would be mostly
  compilation, and the SD card wears for nothing.
- **A cron job on the Pi instead of a GitHub runner.** No GitHub dependency,
  but results would need their own reporting path, and dispatching against a
  branch would need its own interface. The runner gets both for free.

## 9. Open decisions

1. **Does nextest run an archive without `cargo` present?** *Answered: yes.*
   With only `cargo-nextest` on `PATH` it runs the archive from the metadata
   inside it. It does need the source tree at `--workspace-remap`: each test
   runs in its crate's directory there, and `.config/nextest.toml` (the `hil`
   test group) is read from its root. So the rig's job checks out the ref
   first. `libs/wayfinder-hil/nix/archive-check.nix` keeps this checked.
2. **The NanoPi on a switched port** — measure its draw under BLE + LoRa load
   before deciding (§4.2).
3. **Nightly time** — 03:17 UTC is a placeholder.

## 10. Phases

Each is one MR, and each leaves the rig more useful than before it.

1. **Rack and runner.** Assemble §4.1, `nix/machines/hil-rig` (substitute-only,
   updated by hand), `.#wayfinder-hil-archive`, and the workflow's `build` job
   plus steps 1, 2 (the archive only), 4 and 6. The Pi 3 cannot compile the harness itself
   (§4.3), so the archive derivation cannot wait for phase 2. Boards keep
   whatever firmware is on them. Proves the runner, the udev rules, the
   build-to-cache path and the reporting. comin can follow once the toplevel
   is reliably in the cache.
2. **Firmware from the cache.** The `.#firmware-<board>` derivations and
   `WAYFINDER_HIL_FIRMWARE`; step 2 builds images too, and step 3 joins the
   workflow.
3. **Switched power.** §4.5 and §5 tests 1 and 5; step 5 joins the workflow.
4. **The NanoPi.** §4.6 and §5 tests 3, 4 and 6.
5. **RF and timing.** Its own design, once the bench has numbers.

### Failing tests to write first

Per the repo's test-first rule, each harness MR opens with these red:

- `inventory`: a `power` table parses; one missing `port` is an
  `InventoryError`, not a skip.
- `inventory`: a `[[host]]` entry parses and resolves as a role distinct from
  any `[[board]]`; a role named by both is an error.
- `rig`: asking for power on a board with no `power` entry is a `Missing` with
  a reason naming `power`, never a reset.
- `firmware`: with `WAYFINDER_HIL_FIRMWARE` set, `build_example` returns the
  prebuilt image's path and does not invoke `cargo`.

## 11. File map

| path | change |
|---|---|
| `nix/machines/hil-rig/` | new — the Pi's NixOS system |
| `flake.nix` | the `hil-rig` system (and `comin`, if adopted); `wayfinder-hil-archive`, `firmware-*` |
| `nix/default.nix` | the archive and firmware derivations |
| `libs/wayfinder-hil/src/inventory.rs` | `power`, `[[host]]` |
| `libs/wayfinder-hil/src/board.rs` | `power_cycle()` |
| `libs/wayfinder-hil/src/node.rs` | attach over TLS for a host |
| `libs/wayfinder-hil/src/firmware.rs` | prebuilt images via `WAYFINDER_HIL_FIRMWARE` |
| `example.hil.toml` | the new fields, commented |
| `.github/workflows/hil.yml` | new |
| `justfile` | `hil-list` prints uhubctl locations |
