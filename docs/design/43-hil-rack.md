# Design: a hardware-in-the-loop rack that runs itself

**Status:** proposed. Builds on design 21 (`docs/design/21-hardware-in-the-loop-tests.md`),
whose Tier B harness (`libs/wayfinder-hil`) is on `main` and today runs only
when someone sits at a desk with boards plugged in and types `just hil`.

Design 21 §4.6 wrote down what a self-hosted runner would need "so standing one
up later is not a research project". This is that later: a physical rack, the
machine that drives it, where its builds come from, and how a job reaches it.
It also picks up the three gaps design 21 left open
because they needed hardware the desk did not have — switchable power (§6.2),
a second node (§12, test 4), and a Linux node beside the boards.

**Amended 2026-12-12: no GitHub runner.** Jobs reach the rig over SSH from an
operator's machine (`nix run .#hil`), not from a GitHub Actions runner. On a
public repository a self-hosted runner takes a job from any workflow file that
names its labels, including one in a fork's PR, so the repository's settings
were the only boundary around code that runs next to the boards and on the home
network (§6.1). §4.7 and §6.1 describe the SSH path; the runner and `hil.yml`
are gone.

**Amended 2026-12-13: §5 test 5 cannot read a fault record after a power
cut.** The record lives in RAM that a cut erases, so the test as first written
would fail on every board or pass without reading anything. §5 test 5 now says
what the rig can show about recovery, and phase 3 no longer waits on it.

**Amended 2026-12-16: §5 test 4 cannot be built as written.** A Linux node's
only LoRa carrier is the RYLR998, the WL55 relay speaks `lora-link`'s raw-PHY
format, and the two are not interoperable by design (`libs/lora-link/CLAUDE.md`).
§5 test 4 now says what the rack does test about the pair, and what a
Linux-to-WL55 mesh test would need first.

**Amended 2026-12-17: §5 test 3 has no board to run against.** No firmware in
this tree links `NrfBleLink`: the DK and the dongle carry the mesh over
802.15.4 since 24bb7226 dropped the SoftDevice, and `NrfBleLink` cannot share
the `RADIO` peripheral with 802.15.4 (`libs/blue/CLAUDE.md`). §5 test 3 now
says why it is not written, what would make it writable, and why a
Linux-to-Linux BLE test is not a stand-in for it.

## 1. Scope

**In play:**

- **The rack** — what goes on which shelf, and how it is wired (§4.1).
- **`nix/machines/hil-rig`** (new) — the Raspberry Pi's NixOS system: udev
  rules, the SSH job entry point (§4.7), Tailscale, `uhubctl`, and a substitute-only
  Nix that reads the R2 binary cache and never builds (§4.3).
- **`libs/wayfinder-hil`** — three additions, each its own MR: per-port power in
  the inventory (§4.5), a host-node kind for the NanoPi (§4.6), and running
  from prebuilt images instead of building firmware mid-test (§4.4).
- **`nix/default.nix`** — the firmware images and the HIL test archive as Nix
  derivations, so the rig substitutes them instead of compiling (§4.4).
- **`nix run .#hil`** (new, `scripts/hil-run.sh`) — builds what the rig runs,
  copies it there and starts it (§4.7).

**Explicitly not touched:**

- **`ci.yml` and `ci-ok`.** The rig gates nothing (design 21 §4.6,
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
| §4.6 | no runner | the Pi, taking jobs over SSH (§4.3, §4.7) |

And one gap design 21 did not have to face, because nothing in the mesh ran
Linux on the bench: **the Linux node path is untested on hardware.**
`StdBleLink` has never exchanged a frame with `NrfBleLink` over the air, and
the static musl build (PR #240) has never run on the board it was made for.

## 3. Goals and non-goals

**Goals**

1. The HIL suite runs on demand against any branch or commit, started by an
   operator, with no person at the rack.
2. Nothing on the rig is reachable from the internet. It makes only outbound
   connections (the Nix caches, the tailnet).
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
  OP[operator's Mac or gantz] -- "nix run .#hil (build)" --> ARM[aarch64-linux builder<br/>gantz]
  ARM -- "nix copy" --> PI[Raspberry Pi<br/>rig host]
  OP -- "ssh hil-run@ (start, results)" --> PI
  R2[(R2 binary cache)] -- "substitute only" --> PI
  subgraph rack [rack, home LAN]
    PI -- USB --> HUB[7-port switched hub]
    HUB --> DK[nRF52840 DK<br/>J-Link + mgmt]
    HUB --> DONGLE[nRF52840 dongle]
    HUB --> WL55[NUCLEO-WL55JC<br/>STLINK + VCP]
    HUB --> RYLR[RYLR998<br/>via 3.3 V UART]
    PI -- "Ethernet / LAN" --> NANO[NanoPi NEO3 Plus<br/>wayfinder-tap, static]
    NANO -- USB --> BT[BT adapter]
  end
```

Three machines, three jobs, and the split is driven by one fact: **a HIL test
has to run on the machine the boards are plugged into.** The harness opens
`/dev/ttyACM*` and invokes `probe-rs` locally, and a board re-enumerates on
every reset. Everything else — building, scheduling, reporting — can live
elsewhere.

- **The Pi** holds the USB devices and runs the tests, one job at a time, as
  jobs arrive over SSH.
- **An aarch64-linux builder** (`gantz`) builds what the Pi runs, so it runs
  on the Pi as-is. `nix run .#hil` builds there from a Mac, or locally on an
  aarch64-linux machine.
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

- **`hil-run.nix`** — the job entry point (§4.7): an SSH user with a forced
  command, a root launcher it may call through sudo, and a sandboxed transient
  unit that runs each job as the unprivileged `hil` user.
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
no community flake and an aarch64 builder's output runs on it unchanged. Three
limits shape the rest of this design:

- **1 GB of RAM.** Enough to run `probe-rs` and a nextest archive;
  not enough to compile the workspace, which would be killed by the OOM killer
  before it finished. So the Pi never compiling (§4.4) is a requirement from
  phase 1, not an optimisation, and `zramSwap` is on to give a `nix` evaluation
  some headroom.
- **One USB 2.0 bus, shared with Ethernet.** The Pi 3's Ethernet is a USB
  device on the same 480 Mbit/s link as every board. Serial and probe traffic
  are far below that; substituting closures from R2 competes with them, so
  substitution happens in the build step, before anything is flashed.
- **A microSD card holds everything** — the system, the Nix store and each
  job's state directory. It is a high-endurance card, job directories expire
  after 14 days, and `nix.gc` runs weekly so the store does not grow either.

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

Both become Nix derivations, built on an aarch64-linux builder and copied to
the Pi (§4.7), or substituted from R2:

- **`.#wayfinder-hil-archive`** — a crane derivation running
  `cargo nextest archive -p wayfinder-hil`, output a single archive. The job
  runs it with `cargo-nextest nextest run --archive-file … --run-ignored all`.
  It does not need `cargo` to *run* the archive, only the workspace skeleton
  the archive carries for `--workspace-remap` (§9.1).
- **`.#firmware-<board>`** — each board's release ELF, built with crane and the
  fenix embedded target, as `wayfinder-tap-static` is built in PR #240. The
  board crates are separate Cargo workspaces, so each is its own derivation.
- **Inventory-dependent images** (the echo firmware's frequency) become
  parameterised derivations — `firmware-wl55-echo { frequencyHz = …; }` — with
  the frequency coming from `nix run .#hil`, not from parsing `hil.toml` in Nix.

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

What this unlocks: the static musl binary running on the board it was built
for, and `adjtimex` answering on a real NTP-disciplined kernel, which PR #240
could only reason about. BLE interop between `StdBleLink` (NanoPi, USB
adapter, BlueZ) and `NrfBleLink` was first listed here too. It waits on a board
that carries `NrfBleLink` (§5 test 3's amendment), and the NanoPi's BT adapter
stays on the rack for it.

### 4.7 Running a job

An operator starts a job from their own machine:

```sh
nix run .#hil -- [--flake <ref>] [--filter <nextest expr>] [--out <dir>]
```

`scripts/hil-run.sh`:

1. **Builds** `wayfinder-hil-archive` for aarch64-linux: locally on an
   aarch64-linux machine, otherwise on `HIL_BUILDER` (default `gantz`)
   through its store. `--flake` picks what to build: this checkout by
   default, or any flake reference, such as a commit on GitHub.
2. **Copies** the archive to the rig's store as root, with an operator key.
3. **Starts** it: `ssh hil-run@<rig> run <archive> [<filter>]`. The job's
   output streams back over the connection.
4. **Fetches** the job's JUnit and summary (`results <id>`) into
   `<out>/<job id>`, and exits with the job's status.

On the rig (`nix/machines/hil-rig/hil-run.nix`):

- **`hil-run`** is the SSH user. Its keys are `operator-keys.nix`, each with
  `restrict` and a forced command, `hil-gate`. The gate accepts `run` and
  `results` and nothing else. It splits the command line and never evaluates
  it.
- **`hil-job-launch`** runs as root, through a sudo rule naming that one
  program. It checks that the argument is a valid `wayfinder-hil-archive`
  store path, takes `/run/hil-job.lock` (one rig, one job; a second job
  exits 75), and starts the job as a transient systemd unit.
- **The unit** runs `hil-job` as the unprivileged `hil` user. Its sandbox:
  - `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` and
    `NoNewPrivileges`, with only its state directory writable;
  - `IPAddressDeny=any` except loopback and the DUT segment;
  - `RuntimeMaxSec=1h`.

  It reaches the boards through the udev groups of §4.3. Its state directory,
  `/var/lib/hil-jobs/<id>`, keeps the JUnit and summary for 14 days.

The job's steps, in order:

1. **Rig health.** `every_inventoried_board_answers` on its own: every
   `[[board]]` and every `[[host]]` answers `GetNodeInfo`. A failure here ends
   the job as **rig unhealthy**: a distinct summary heading and exit status (2),
   and no test runs (goal 4). A rig fault is never reported as a test failure.
2. **Substitute.** The archive arrives by `nix copy` (step 2 above); firmware
   images will arrive the same way, or from R2.
3. **Flash** each board from the built images: `hil flash`
   (`libs/wayfinder-hil/src/flash.rs`), run as the archive's own `bin/hil`
   rather than the rig's `hil` so it is the run's commit, writes each
   probed board's node images from `WAYFINDER_HIL_FIRMWARE` (a DK's bootloader,
   then its application), resets it, and waits for it to answer its
   management port. A board whose node image serves no management port (the
   WL55 relay, until #75) cannot answer, so its reset and boot-remap check are
   the only evidence it booted, and the summary says it cannot report a build.
   A board that could not be flashed is a rig fault (exit 2); one flashed that
   never answers is the firmware's (exit 1). So the rig's inventory holds
   the boards the archive has images for, the DK and the WL55
   (`libs/wayfinder-hil/nix/archive-check.nix` runs `hil flash --check` to keep the archive holding
   an image for every kind `hil flash` can write). The build-identity test
   skips the WL55 with a reason, since a relay with no management port cannot
   report a build. The dongle has no probe, and the rig has no way to flash
   it without a hand on its button, so `hil flash` skips it with a reason and
   it stays out of the rig's inventory: there, the build-identity test would
   fail on its hand-flashed firmware every job. Which path it gets (Nordic
   USB DFU, or design 31's management-API firmware push once the dongle runs
   an A/B image) is wf-309's to settle. The images
   are `nix/firmware.nix`'s, stamped with the archive's own identity and
   carried in it as `$archive/firmware`, so the job flashes every run and
   the default filter includes `every_board_runs_the_build_in_this_tree`.
   A flash that is not clean stops the job before the run.
4. **Run** the archive. Design 21's nextest group still serialises board access.
5. **Recover once.** A test that fails because its board stopped answering
   power-cycles that board and reruns *that test* once, and the summary says it
   did. A pass on retry is reported as a flake, not a pass: design 21 §6.4's
   re-run culture is exactly what an automatic retry could hide.
   Built as nextest's retry plus a check on it, because nextest cannot see
   *why* a test failed. The `hil` profile retries every failed test once
   (`retries = 1`). On the retry, and only there, `Node::attach` power-cycles a
   board that does not answer, at most once per try, and prints a `RECOVERED:`
   line that `hil-report` puts beside the flake or failure
   (`libs/wayfinder-hil/src/recovery.rs`). A test that failed for any other
   reason is retried as well, against a board that still answers. That costs
   one rerun and changes no verdict: a flake still fails the run. A board with
   no `power` table is never reset instead, so its retry fails and says why.

   **The rig's USB host is recovered on any try**, under different rules,
   because it is most likely the rig failing, not the board. The Pi's `dwc2`
   controller wedges a full-speed device's port after the device drops off the
   bus abruptly, which every `probe-rs reset` of a DK does: within a handful of
   resets the board, healthy, is no longer enumerated at all, and no
   power-cycle of the board clears it. Rebinding the controller does. So
   `Node::attach`, on any try and once per try, asks the rig for a host reset
   when a silent board's USB device is known to be *gone from the bus* (by the
   USB device listing, not its tty), never when it is still enumerated but not
   answering, which is the board's own fault, and never when the listing, or
   some device's serial in it, could not be read.

   The job asks by creating `ask/request` in a directory the rig's root-side
   `hil-usb-reset` path unit watches (`nix/machines/hil-rig/hil-run.nix`),
   since the job itself runs without privilege. The directory is root's and
   only `ask/` in it is the job's, so the root service never writes where the
   job could plant a symlink. The service claims the request by renaming it to
   `taken` in one step, so a request the harness withdrew at its deadline is
   never carried out, and a claimed one is waited on until the service removes
   `taken`, after writing `error` if it failed. Anything the harness cannot
   read along the way is a rig fault, never a success.

   The reset cuts no board's power and touches a board only through its USB
   links, though every device on the bus re-enumerates, and the Pi's Ethernet
   with them. A hung firmware is as silent afterwards. But a firmware that
   wedges its *own* USB stack also drops off the bus, and the reset revives
   that too, so a pass after a host reset is not clean: `hil-report` gives the
   run its own **recovered** verdict, with the `RECOVERED:` line beside the
   pass, the skip, or the health step's "healthy".

   Because every device re-enumerates, the harness waits for the board's probe
   as well as its management port, and after a reset every probed board
   attached later in that try waits for its probe too. A probe that does not
   return is a rig fault, as is a reset the rig fails (it says why), never
   takes, or does not finish. A board still silent after the reset is the
   board's own silence and goes on to the power-cycle rules above. While the
   test holds another connection open, which the reset would cut, the reset is
   withheld, said so in a `RECOVERED:` line, and the board likewise goes on to
   the power-cycle rules: a test that attaches several boards gets the host
   reset only for a board that vanishes before it holds any other.
6. **Report.** The summary (pass, fail, skip with reasons, flakes), the
   diagnostic bundles from `Node::with_diagnostics`, and the store paths of
   everything flashed.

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
  green. It exits 1 on a **recovered** run as well, one where nothing failed
  but a test needed a USB host reset to get there.

Both print the summary as markdown. `hil-report` reaches the Pi with the
archive (goal 3): it is an output of the archive derivation, which also
carries the workspace skeleton `--workspace-remap` needs (§9.1), so the rig
needs no checkout. Each step moves its JUnit aside before the next nextest
runs, so a nextest that dies before writing a report leaves no file, and
`hil-report` fails on the missing report instead of reading the previous
step's.

Nothing runs on a schedule. A nightly run would be a timer on an operator's
machine calling `nix run .#hil`, kept outside the rig so the rig never starts
work on its own.

## 5. Tests this rack makes possible

Ordered by what they would catch. The first two need nothing but this design.

1. **Power-cut persistence** — design 21 §5 test 3 under `power_cycle()`, plus
   the A/B flash store surviving a cut mid-write (cut timing from the host).
   The first half is `a_power_cut_restores_the_credential_and_the_clock`
   (`tests/clock.rs`), on `alpha` once it has a `power` table. It judges the
   cut before anything else (`PowerCycleOutcome::require_restart`), because a
   board that never lost power still holds its credential in RAM and would
   pass. The mid-write half is not written: `uhubctl` cannot time a cut to
   within a flash write, and #336 recommends leaving it to
   `wayfinder-storage`'s `FlashStore` host tests, which can tear a write at
   any byte, unless a rig run shows a failure they cannot reproduce.
2. **Two-board mesh** — design 21 §5 test 4: DK and dongle over 802.15.4, a
   route appears in each's `GetRoutingTable`.
3. **BLE interop** — first written as: the NanoPi's `StdBleLink` and the DK's
   `NrfBleLink` exchange OGMs. **No board can run it, and it is not written**
   (amended 2026-12-17):
   - **No firmware links `NrfBleLink`.** 24bb7226 (2026-09-08) moved the DK
     and the dongle onto 802.15.4 and dropped the SoftDevice. `NrfBleLink`
     needs the SoftDevice, which claims the `RADIO` peripheral that
     802.15.4 uses, so one image can never carry both
     (`libs/blue/CLAUDE.md`, "RADIO-peripheral exclusivity"). Nothing in
     `bins/` depends on `blue` or `nrf-softdevice` today. The ESP boards
     have no mesh medium at all yet.
   - **A test against the DK's real image would pass vacuously or fail
     always.** Waiting for the NanoPi to see the DK in its originator table
     fails on every run, whatever `blue` does. Weakened to "the NanoPi's
     BLE link came up", it passes without the two backends ever exchanging
     a frame, and their exchange is the point. The two frame advertising
     data differently (the nRF wraps it in `build_fragment_ad`, BlueZ
     builds the structure itself), and the bytes this crate produces are
     pinned on the host: `libs/blue/src/frame.rs`'s
     `build_fragment_and_build_fragment_ad_agree_on_the_wire` checks that
     both paths yield byte-identical fragments. What no host test can see
     is what BlueZ and the SoftDevice do with those bytes: the AD
     structure BlueZ builds and puts on the air, which reports its scanner
     filters out, and what the SoftDevice accepts and emits within its
     limits. Only the two stacks talking over the air show that.
   - **A second Linux node is not a stand-in.** Two `StdBleLink`s talking
     to each other test one backend against itself, which is a weaker
     capability swapped in silently (§4.5's rule, applied to a link). It
     would also need a second `[[host]]` with its own adapter.
   - **What would make it writable:** a firmware image that carries
     `NrfBleLink`. That is the firmware engineer's to decide. It could be a
     BLE build of the DK, flashed for this test only and rejoined to
     802.15.4 after it, or a board whose radio is free for BLE. Either
     comes with its own `.#firmware-*` image, so `hil flash` can put it on
     the board, and a firmware PR. Until one exists the rack has no test
     here, and nothing silently passes in its place. `just
     build-loose-drivers` keeps `NrfBleLink` compiling meanwhile.
4. **Linux-to-LoRa** — first written as: the NanoPi's RYLR998 and the WL55
   relay exchange mesh traffic. **That cannot pass, and is not written**
   (amended 2026-12-16):
   - **The two speak different formats on purpose.** A Linux node's only LoRa
     carrier is `wayfinder-tap`'s `Rylr998` link, which goes on air behind
     the module's five-byte header. The WL55 relay drives its SX126x raw, with
     `libs/lora-link`'s three-byte header and no module header. The two are
     not interoperable and must not be unified (`libs/lora-link/CLAUDE.md`).
   - **The module drops what the relay sends.** The RYLR998's firmware
     silently discards a packet without its header, with no `+RCV` and no
     `+ERR`. The bench measured it on 2026-10-03, and
     `a_rylr998_silently_drops_a_packet_without_its_header`
     (`tests/reyax_interop.rs`) pins it. So the NanoPi would never hear the
     relay, and a test that waits for the relay in the NanoPi's routing table
     would fail on every run, whatever either side's firmware does.
   - **What the rack does test about the pair** is that rule from both sides, a framed packet crossing and an unframed one dropped:
     `tests/reyax_interop.rs` drives the WL55 (under its echo firmware) and a
     RYLR998 over real RF, so a module firmware update that changes the rule
     shows up as a red test.
   - **What a mesh test would need first** is a carrier both ends share: a
     `lora-link` `LinkT` for Linux over a raw SX126x radio, a transport
     `wayfinder-tap` does not have. That is a driver and a new
     `LinkTransport`, outside this rack's design, and nothing on the roadmap
     asks for one.
   - **So the NanoPi carries no LoRa module.** The second RYLR998 first drawn
     on it served only this test, and no other test here uses it: the rack's
     one RYLR998 is the hub's, driven by the harness in
     `tests/reyax_interop.rs`. §4's diagram no longer shows it. A carrier
     that could reach the WL55 would come with its own radio and its own
     design.
5. **Recovery** — first written as: wedge a board (the HardFault reproduction
   design 21 already has), assert the harness power-cycles it and reads the
   fault record from `GetLogs` on the next boot (design 21 §12's deferred
   "reset and re-read"). **That cannot pass, and is not written** (amended
   2026-12-13):
   - **A power cut erases the record.** `wayfinder_nrf::fault` keeps it in
     `.uninit`, which survives `SYSRESETREQ` and holds garbage after a
     power-on. The log ring that would carry the next boot's report is RAM
     too. So a test that cuts power and then looks for a CFSR fails on every
     board. Weakened to "a record if there is one", it passes without having
     read anything.
   - **A board that faults does not need the cut.** Both fault handlers
     reboot through `SYSRESETREQ` and report at the next boot. The management
     attach soak (`repeated_management_attach_does_not_fault_the_board`,
     #106) already reads that report when uptime goes backwards. The handlers
     halt only after three faults in a row before `mark_boot_healthy`, which
     is a bring-up fault that recurs on every boot.
   - **The boards that need the cut leave nothing to read.** A board needs
     recovery's power cut (§4.7 step 5) when it halted after that third fault,
     or hung without faulting, for example in a deadlock or a stuck USB stack,
     or stopped in `node::run`'s own `halt()` on an 802.15.4 bring-up failure
     (`libs/wayfinder-nrf/src/node.rs:189-195`), which skips the fault
     handlers. The first kind's evidence is erased by the cut. The other two
     never had any.
   - **Nothing can wedge a board on demand.** There is no fault-injection
     request, and the #106 fault has no recorded reproduction since the
     SoftDevice came out. A test that waits for a real wedge passes vacuously
     on every run that does not get one.

   The options:
   1. **No rig test.** Recovery's decisions are host tests
      (`libs/wayfinder-hil/src/recovery.rs`: first try, no `power` table, at
      most once, the `RECOVERED:` line per outcome). The rig shows recovery
      working when a real wedge happens, and its report says so beside the
      flake or failure. Costs nothing. The gap it leaves is that a halted
      board's CFSR is lost to the cut.
   2. **Reset over the probe before cutting power**, on a board that has one:
      RAM survives, so the next boot reports the fault, and the power cut is
      kept for a board the reset does not bring back. This is a harness change
      inside this lane. It does not break §4.5's rule against swapping a reset
      for a cut, because it does not swap: the reset is tried first and the
      cut still follows when the reset fails. RAM survives the reset on the
      DK only because its bootloader keeps its stack clear of `.uninit`
      (`bins/wayfinder-nrf52840/memory.x:30-33`); a bootloader RAM change
      breaks this option. The rack has a board it applies to, the DK
      (`alpha`), which has a probe and a management port (§4.1). The WL55 has
      a probe but no management port to read the report from.

      On the DK it still reads nothing for the board that needs it. A board
      halts only on its third fault before `mark_boot_healthy`
      (`node.rs:306`), and the management port is served only after that
      call. So a reset boots the same image into the same bring-up fault,
      which halts it again (the count survives the reset too) before
      `GetLogs` can be answered. `report_retained` does log the record into
      the ring at boot, but the ring is unreadable until the node is up. The
      option helps only a bring-up fault that happened three times in a row
      and then does not recur, and no such board has been seen.
   3. **Keep the fault record in flash**, so it survives a cut. That is a
      firmware change and the firmware engineer's to design. It writes flash
      from a fault handler and wears a page with every fault. Nothing yet has
      shown a halted board whose CFSR was needed and lost.
   4. **A fault-injection request** that wedges a board on demand, so the test
      has a state to reach. It is a wire change, which is Ben's, and it gives
      anyone with management access a way to halt a node.

   **Recommendation: option 1 now. Options 2, 3 and 4 wait for a halted
   board whose cause the rig could not find.** That is one bar for all
   three, and none has met it: no halted board has yet lost a CFSR that was
   needed. Option 2 is not deferred for want of a board (the DK is on the
   rack) but because, on the board it applies to, it reads nothing in the
   one case it is for. If it is ever built, it needs its own failing host
   test first: a probed board that does not answer is reset before it is
   cut, and a board without a probe goes straight to the cut.
6. **Static binary on its target** — `wayfinder-tap-static --version` and a
   `GetNodeInfo` on the NanoPi, so PR #240's artifact is exercised by a test
   rather than by hand. Written as `every_host_runs_the_build_in_this_tree`:
   the `GetNodeInfo` half, under the same rule as the boards' build-identity
   test (`provenance::check`). The `--version` half is the flake's
   `static-identity` check, which needs no rig. The rig's default run leaves
   the test out until the deploy step exists.

## 6. Security

### 6.1 Who can run code on the rig

A job is arbitrary code on a machine on a home network and the tailnet, next to
the boards. So the set of people who can start one is the set of operator
keys, and nothing else:

- **No CI service can start a job.** This design first used a GitHub Actions
  runner. On a public repository a self-hosted runner takes a job from any
  workflow file that names its labels, including one in a fork's PR, and
  anyone with write access can push such a file to a branch. The workflow's
  own triggers were not the boundary; the repository's approval settings were.
  The runner is gone, and the rig holds no GitHub token.
- **`hil-run`'s keys can only start a job or read results.** The forced
  command takes no shell, no forwarding and no pty, and passes only a
  validated store path and a filter string to the launcher.
- **Copying the archive needs root**, because the rig's Nix accepts unsigned
  paths only from a trusted user. So today a `hil-run` key is useful only
  alongside an operator's root key. A key that should start jobs without root
  needs the archive signed with a key the rig trusts, or substituted from R2.
- **The job is unprivileged and boxed in** (§4.7): it runs as `hil`, has device
  access through udev groups only, and has no network beyond loopback and the
  DUT segment. It runs in a transient unit whose filesystem is read-only apart
  from its own state directory.
- **The job holds no secrets.** R2 reads go through `nix-daemon`, whose
  read-only token the job cannot see. That token is the only secret the rig
  holds.

### 6.2 The rig's network position

- **The Pi is reachable on the tailnet and nowhere else.** No port-forward, no
  public listener.
- **The boards' management ports are USB-only**, so #59's open port is reachable
  from the Pi's `hil` user and nobody else. That is design 21 §7.1's argument,
  unchanged: physical (here, local-user) access is already total control.
- **The NanoPi's management listener is on the LAN.** It uses TLS and the
  ordinary access tiers, so this adds nothing new — but the NanoPi should sit on
  a VLAN or at least not be port-forwarded, since a DUT runs branch builds.
- **Cache trust runs one way.** The Pi trusts whatever the cache's key signed
  and can only read. Paths an operator copies in are trusted because an
  operator's root key copied them.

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
- **A GitHub Actions runner on the Pi** (this design's first version). It gets
  dispatch, scheduling and a results page for free. Rejected after it ran:
  on a public repository the runner takes a job from any workflow naming its
  labels, so the repository's settings, not this design, decided who could run
  code on the rig (§6.1). Restricting a runner to one workflow needs an
  organisation's runner groups.
- **A lab scheduler** (labgrid, LAVA) or **a CI server** (Buildbot, Laminar,
  Woodpecker). Each adds a server and its own accounts. For one rig and two
  operators, SSH keys and a systemd unit give the same isolation with nothing
  new to run. Worth revisiting with more rigs, or with operators who should
  not hold root.

## 9. Open decisions

1. **Does nextest run an archive without `cargo` present?** *Answered: yes.*
   With only `cargo-nextest` on `PATH` it runs the archive from the metadata
   inside it. It does need the source tree at `--workspace-remap`: each test
   runs in its crate's directory there, and `.config/nextest.toml` (the `hil`
   test group) is read from its root. The archive carries that skeleton in its
   output (`workspace/`), so the rig needs no checkout.
   `libs/wayfinder-hil/nix/archive-check.nix` keeps this checked.
2. **The NanoPi on a switched port** — measure its draw under BLE load
   before deciding (§4.2).
3. **Nightly time** — 03:17 UTC is a placeholder.

## 10. Phases

Each is one MR, and each leaves the rig more useful than before it.

1. **Rack and job path.** Assemble §4.1, `nix/machines/hil-rig` (substitute-only,
   updated by hand), `.#wayfinder-hil-archive`, and `nix run .#hil` with
   steps 1, 2 (the archive only), 4 and 6. The Pi 3 cannot compile the harness itself
   (§4.3), so the archive derivation cannot wait for phase 2. Boards keep
   whatever firmware is on them. Proves the job path, the udev rules and the
   reporting. comin can follow once the toplevel
   is reliably in the cache.
2. **Firmware from the cache.** The `.#firmware-<board>` derivations and
   `WAYFINDER_HIL_FIRMWARE`; step 2 copies images too, and step 3 joins the
   job.
3. **Switched power.** §4.5 and §5 test 1; step 5 joins the job. (§5 test 5
   is not a rig test; see its amendment.)
4. **The NanoPi.** §4.6 and §5 test 6 (tests 3 and 4 are not buildable;
   see their amendments).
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
| `nix/machines/hil-rig/hil-run.nix` | new — the SSH job entry point (§4.7) |
| `scripts/hil-run.sh` | new — `nix run .#hil` |
| `justfile` | `hil-list` prints uhubctl locations |
