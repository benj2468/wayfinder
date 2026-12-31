# Wayfinder task runner.
#
# This repo is deliberately *not* one Cargo workspace, so no single `cargo`
# invocation covers it. Each firmware binary carries its own `[workspace]` (a
# bare-metal target triple, linker script and panic handler must not leak into
# the host build), `libs/wayfinder-py` carries its own (it needs a linkable
# libpython), and `bins/wayfinder-web` is a member whose `default` feature set
# is empty on purpose — so `cargo build --workspace` compiles a stub of it and
# `cargo nextest run --workspace` never sees its tests.
#
# The practical consequence is that "did I break anything?" takes a dozen
# separate commands, each run from the right directory with the right features.
# Every recipe here mirrors the corresponding `.github/workflows/ci.yml` job, so
# a green `just ci` locally covers the same set of checks the pipeline runs
# (plus a couple of things CI doesn't gate on yet, like `buf lint`).
#
# Start with `just` (lists everything), `just ci` (the full gate), or one of the
# per-area aggregates: `just build`, `just clippy`, `just test`.
#
# Recipe summaries in `just --list` come from the `[doc(...)]` attributes:
# `just` otherwise takes only the last line of a comment block, which turns
# every explanation below into a nonsense one-liner.

# Bare-metal target for the Cortex-M4F boards (both nRF52840s and the STM32F411).
# Kept in sync with the `rustup target add` in containers/testenv.Dockerfile and
# `bareMetalTarget` in flake.nix.
bare_metal_target := "thumbv7em-none-eabihf"

# Strip this checkout's path from every board image. `tracing` names each log
# callsite after its source file, so without this an image stores the absolute
# path a couple of hundred times: kilobytes of flash, and a size that depends on
# where the tree was cloned. Log lines and panics then read `./libs/...`; a
# debugger resolves that when started from the repository root.
#
# The per-target variable because Cargo joins it with the `rustflags` in each
# board's `.cargo/config.toml`, where `RUSTFLAGS` would replace them and drop the
# linker script. It joins only `[target.<triple>]` flags, never `[build]` ones,
# so a board must keep its flags in the former. Keep in step with CI's
# `build-stack-budget` and `nix/firmware.nix`; `scripts/footprint.py measure`
# fails on an image that missed it.
_remap := "--remap-path-prefix=" + justfile_directory() + "=."
export CARGO_TARGET_THUMBV7EM_NONE_EABIHF_RUSTFLAGS := _remap
export CARGO_TARGET_THUMBV7EM_NONE_EABI_RUSTFLAGS := _remap
export CARGO_TARGET_RISCV32IMAC_UNKNOWN_NONE_ELF_RUSTFLAGS := _remap
export CARGO_TARGET_XTENSA_ESP32_NONE_ELF_RUSTFLAGS := _remap
export CARGO_TARGET_XTENSA_ESP32S3_NONE_ELF_RUSTFLAGS := _remap

# Browser target for `bins/wayfinder-web`'s hydration bundle.
wasm_target := "wasm32-unknown-unknown"

# `nrf-ieee802154` is a root-workspace member that reaches the nRF52840's
# registers through `nrf-pac`, whose interrupt-vector table is placed with
# `#[link_section = ".vector_table.interrupts"]` — an ELF section name Mach-O
# has no way to express (it wants `__SEGMENT,__section`). So the crate cannot
# be compiled for a macOS *host* at all, and any root-workspace command that
# includes it fails there before reaching anything else.
#
# Dropping it on macOS costs its unit tests locally and nothing else: the
# coverage that matters is `build-embedded`, which cross-compiles both nRF
# boards (and so this crate, which they link) for `bare_metal_target` — the
# only target it ever runs on — and works on every host. CI is Linux, so it
# stays fully covered there.
host_workspace_excludes := if os() == "macos" { "--exclude nrf-ieee802154" } else { "" }

[doc("List the available recipes.")]
default:
    @just --list --unsorted

# ---------------------------------------------------------------------------
# Aggregates
# ---------------------------------------------------------------------------

[doc("Everything CI runs, in CI's order — the full pre-push gate.")]
ci: fmt-check lint build clippy test

[doc("Compile every workspace: host, web, embedded, python.")]
build: build-workspace build-web build-web-release build-embedded build-py

[doc("Lint every workspace with warnings denied.")]
clippy: clippy-workspace clippy-web clippy-embedded clippy-py

[doc("Run every test suite: host, web, python.")]
test: test-workspace test-web test-pytest

# `cargo clean` only ever empties the target directory of the workspace it is
# run from, so reclaiming the disk takes one invocation per workspace — the same
# split the build recipes work around. `bins/wayfinder-web` shares the root
# target directory (it is a member), so it needs no separate clean.
[doc("Remove every build/download cache: each workspace's target, plus infra's providers.")]
clean: clean-workspace clean-py clean-embedded clean-fuzz clean-infra

# Only the provider plugins `tofu init` downloads (~450 MB), re-fetched at the
# versions `.terraform.lock.hcl` pins. Never the `terraform.tfstate` beside it:
# there is no remote backend, so that file is the only record of what is deployed.
[doc("Remove the OpenTofu provider cache under infra/oracle (never its state).")]
clean-infra:
    rm -rf infra/oracle/.terraform

# ---------------------------------------------------------------------------
# Root workspace
# ---------------------------------------------------------------------------

[doc("Build the root workspace (no_std core, host crates, tooling).")]
build-workspace:
    cargo build --workspace {{ host_workspace_excludes }}

# Lints every target — libs, bins, tests and examples — so findings in test code
# can't accumulate unnoticed.
[doc("Lint the root workspace, all targets, warnings denied.")]
clippy-workspace:
    cargo clippy --workspace {{ host_workspace_excludes }} --all-targets -- -D warnings

[doc("Run the root workspace's tests.")]
test-workspace:
    cargo nextest run --workspace {{ host_workspace_excludes }} --release
    # The auth suite again on the boards' rolled SHA-512, so a board and the
    # CA are checked against the same known answers (#73).
    cargo nextest run -p wayfinder-auth --features compact-sha512 --release

# ---------------------------------------------------------------------------
# Hardware-in-the-loop (libs/wayfinder-hil)
# ---------------------------------------------------------------------------
#
# Tests that drive a real board over its management API (design 21). They are
# `#[ignore]`d, so `test-workspace` compiles them and runs none — the crate is a
# workspace member precisely so it keeps compiling on machines with no boards,
# which is what stops it rotting between bench sessions.
#
# Never a CI gate: the shared runner has no boards, by the same argument that
# keeps the wall-clock benchmarks manual. On the rack they run as a job an
# operator starts with `nix run .#hil` (design 43 §4.7); this recipe is for
# boards plugged into the machine you are on.
#
# With no `hil.toml` every test skips with a reason and this exits clean, so
# running it on a machine with nothing plugged in is a no-op rather than a
# failure. Copy `example.hil.toml` to get started.
#
# To flash a DK, run `just flash-nrf52840`: it writes the bootloader, then runs
# the application, whose runner flashes it and attaches RTT. Every other board
# has its own `just flash-<board>`. Prefer these to a bare `cargo run --release`
# in a board's directory, which builds with the devShell's nightly and not with
# the compiler the stack gate checked.

[doc("Run the hardware tests against the boards in hil.toml.")]
hil *ARGS:
    cargo nextest run -p wayfinder-hil --run-ignored all {{ ARGS }}

[doc("Show the attached probes and how hil.toml resolves against them.")]
hil-list:
    @echo "=== probes ==="
    -probe-rs list
    @echo ""
    @echo "=== serial devices, as the harness sees them ==="
    cargo run -q -p wayfinder-hil --bin hil-devices
    @echo ""
    @echo "=== inventory ==="
    cargo nextest run -p wayfinder-hil --run-ignored all -E 'test(every_inventoried_board_answers)' --no-capture

# `tests/fresh_board.rs` is about a board that has **never held a credential**,
# and since design 22 a credential is durable — so every other hardware test
# destroys that precondition. Running them all in one invocation means that
# binary always skips, whatever order nextest happens to pick, which is how
# design 20's headline regression test spent a bench session reporting green
# without ever executing. Hence a command that blanks the board and runs it
# alone.
#
# Three steps, and the middle one is the load-bearing one:
#
# - `probe-rs erase` wipes the whole chip. A reflash does *not*: `download`
#   erases only the sectors the image covers, and the node record lives in two
#   pages the linker keeps clear of it — precisely so a node keeps its identity
#   across a firmware update.
# - `probe-rs download` rather than `cargo run`, which is otherwise the better
#   way to flash this board: its runner is `probe-rs run`, which attaches RTT
#   and does not return, so it cannot be chained ahead of a test.
# - Both images go back. The erase takes the bootloader at 0 with everything
#   else, and the application now links at 0x7000 (design 31 §3.6), so
#   downloading it alone leaves a chip with nothing to boot.
# - Single-board bench, so no `--probe` selector — the same assumption
#   `hil-list` makes.
[doc("Erase the DK, reflash it, and run the tests that need a blank board.")]
hil-fresh: (_ci-rust "bins/wayfinder-nrf52840-boot" "cargo build --release --locked") build-nrf52840-release
    probe-rs erase --chip nRF52840_xxAA
    probe-rs download --chip nRF52840_xxAA \
        bins/wayfinder-nrf52840-boot/target/{{ bare_metal_target }}/release/wayfinder-nrf52840-boot
    probe-rs download --chip nRF52840_xxAA \
        bins/wayfinder-nrf52840/target/{{ bare_metal_target }}/release/wayfinder-nrf52840
    cargo nextest run -p wayfinder-hil --run-ignored all -E 'binary(fresh_board)'
# ---------------------------------------------------------------------------
# Benchmarks (libs/wayfinder-bench)
# ---------------------------------------------------------------------------
#
# Two kinds of measurement live in that crate, and they are used differently.
#
# The criterion suites (`bench`) are wall-clock timings. They are for *reading*
# — comparing a baseline you took before a change against one you take after —
# and are deliberately never gated in CI: a shared docker runner's timings vary
# by more than most real regressions, so a threshold there would either fire
# constantly or catch nothing.
#
# The alloc suite (`bench-alloc`) is an allocation *count*, which is identical
# on a loaded runner and a quiet laptop. That one is asserted, and CI runs it
# with the tests. See `libs/wayfinder-bench/benches/alloc.rs` for why the
# allocation-free property is worth a gate of its own.

[doc("Run every benchmark suite (wall-clock timings; several minutes).")]
bench:
    cargo bench -p wayfinder-bench

# Criterion writes each baseline under `target/criterion/<bench>/<name>`, so the
# usual loop is: save one on `main`, make the change, then compare against it.
[doc("Run the benchmarks and save the results as a named baseline.")]
bench-save name:
    cargo bench -p wayfinder-bench -- --save-baseline {{ name }}

[doc("Run the benchmarks and compare against a saved baseline.")]
bench-against name:
    cargo bench -p wayfinder-bench -- --baseline {{ name }}

# `critcmp` renders two saved baselines side by side with the percentage delta,
# which is far easier to scan than criterion's own per-benchmark output.
# Install it with `cargo install critcmp` if it isn't on PATH.
[doc("Compare two saved baselines as a table (needs critcmp).")]
bench-cmp a b:
    critcmp {{ a }} {{ b }}

# Fast (a few seconds) and deterministic, which is why CI can gate on it.
# Behind the `alloc-gate` feature so a plain `just bench` doesn't try to hand
# criterion's arguments to divan's parser; see the feature's note in
# libs/wayfinder-bench/Cargo.toml.
[doc("Assert the packet-planning core allocates nothing per frame.")]
bench-alloc:
    cargo bench -p wayfinder-bench --features alloc-gate --bench alloc

# `--test` runs every benchmark exactly once, asserting nothing about timing.
# It is the cheap check that the fixtures still converge and the benches still
# compile — worth running after touching routing, without paying for a full
# measurement pass.
[doc("Smoke-run every benchmark once, without measuring.")]
bench-smoke:
    cargo bench -p wayfinder-bench -- --test

# The `test-rust` CI job reports this number for the coverage badge.
[doc("Run the root workspace's tests with a coverage summary.")]
coverage:
    cargo llvm-cov nextest --workspace {{ host_workspace_excludes }}

# Also drops the `cargo leptos` site bundle, which lands under the same target
# directory.
[doc("Remove the root workspace's target directory.")]
clean-workspace:
    cargo clean

# ---------------------------------------------------------------------------
# bins/wayfinder-web
# ---------------------------------------------------------------------------
#
# A workspace member that still needs its own invocations: its `default`
# features are empty (so a plain workspace build proves nothing) and its tests
# sit behind `mock-node`. Both halves are built — the wasm one is where a
# misplaced `cfg` hides, since it drops every server-side dependency.

[doc("Build both halves of the web dashboard (axum server + wasm bundle).")]
build-web:
    cargo build -p wayfinder-web --features ssr
    cargo build -p wayfinder-web --features hydrate --target {{ wasm_target }}

[doc("Lint the web dashboard against its canned node.")]
clippy-web:
    cargo clippy -p wayfinder-web --features mock-node --all-targets -- -D warnings

[doc("Test the web dashboard against its canned node.")]
test-web:
    cargo nextest run -p wayfinder-web --features mock-node --release

# `cargo leptos` runs wasm-bindgen and emits the site bundle the binary serves.
[doc("Build the web dashboard the way it actually ships.")]
build-web-release:
    cargo leptos build --release

[doc("Serve the web dashboard with live reload, for local development.")]
watch-web:
    cargo leptos watch

# ---------------------------------------------------------------------------
# Static (musl) host binaries
# ---------------------------------------------------------------------------
#
# `wayfinder-tap`, `wayfinder-ctl` and `wayfinder-tui` as single static files, for a host whose
# libc is not glibc (an Alpine router board) or any Linux of the same arch:
# copy the file over and run it. Built by Nix (`mkWayfinderStatic` in
# nix/default.nix); on a Mac this needs a Linux builder for the named arch.
# CI's `build-static` job builds the same packages.

[doc("Build static musl wayfinder-tap, -ctl and -tui for <arch>-linux.")]
static-binaries arch="aarch64":
    nix build --out-link result-static-{{ arch }} \
        .#packages.{{ arch }}-linux.wayfinder-tap-static \
        .#packages.{{ arch }}-linux.wayfinder-ctl-static \
        .#packages.{{ arch }}-linux.wayfinder-tui-static

# ---------------------------------------------------------------------------
# Cloud certificate authority
# ---------------------------------------------------------------------------
#
# The one deployment target that is not a board and not a container: a
# `wayfinder-tap` in provider mode on an Always Free cloud instance. See
# `infra/oracle/README.md` for the runbook and `docs/design/implemented/11-cloud-auth-provider.md`
# for why it looks like this.

[doc("Build the cloud CA's NixOS system (no cloud account needed).")]
build-ca:
    nix build .#nixosConfigurations.wayfinder-ca.config.system.build.toplevel

# A full VM test: CA-mode startup, an empty capability set, and a real
# request/submit/approve/collect/install enrollment cycle between two nodes.
[doc("Run the cloud CA's NixOS VM test.")]
test-ca:
    nix build .#wayfinder-ca-provider

# The full lifecycle — provision, install, secrets, update, verify — lives in
# `scripts/wayfinder-ca.sh`, which reads the instance address out of OpenTofu
# state rather than taking it as an argument. These are thin passthroughs so
# the common verbs are discoverable from `just --list`; run the script directly
# for the rest (`./scripts/wayfinder-ca.sh --help`).

[doc("Create or reconcile the cloud CA's instance (tofu apply).")]
ca-provision:
    ./scripts/wayfinder-ca.sh provision

# Destructive and normally run once: it erases the instance's boot volume.
# Use `ca-update` for an already-installed node.
[doc("Install NixOS onto the provisioned CA instance (DESTRUCTIVE, first time only).")]
ca-install:
    ./scripts/wayfinder-ca.sh install

[doc("Copy the offline-minted trust material onto the CA.")]
ca-secrets:
    ./scripts/wayfinder-ca.sh secrets

[doc("Roll a config or code change out to the running CA (nixos-rebuild switch).")]
ca-update:
    ./scripts/wayfinder-ca.sh update

[doc("Prove the deployed CA answers over the management API.")]
ca-verify:
    ./scripts/wayfinder-ca.sh verify

[doc("Forward the CA's web dashboard to http://127.0.0.1:8080.")]
ca-dashboard:
    ./scripts/wayfinder-ca.sh dashboard

# ---------------------------------------------------------------------------
# wayfndr.dev landing page
# ---------------------------------------------------------------------------
#
# `www/` is a hand-authored static site with no framework and no bundler, so
# "building" it is assembling a directory: the page's own files plus the logo,
# which is pulled in from `assets/logo/` rather than copied into `www/` so the
# mark keeps one source of truth. `scripts/build-site.sh` does that, and
# `wayfinder-ca.sh` calls the same script — a local `just site-deploy` and a CA
# rollout upload byte-identical directories.
#
# `site-deploy` here is the *preview* path. Production goes out with the node,
# from `wayfinder-ca.sh update` (or `wayfinder-ca.sh site` on its own).
#
# The Pages project itself is provisioned in `infra/oracle/site.tf`, and that
# script reads its name out of `terraform.tfvars`. The default is repeated here
# because a `just` recipe has no business parsing tfvars; rename in both places.

[doc("Assemble the wayfndr.dev landing page into dist/site.")]
site-build: sandbox-wasm
    ./scripts/build-site.sh

[doc("Serve the built landing page at http://127.0.0.1:8899.")]
site-serve: site-build
    @echo "wayfndr.dev preview -> http://127.0.0.1:8899"
    cd dist/site && python3 -m http.server 8899

[doc("Serve the landing page at http://127.0.0.1:8899, rebuilding and reloading on every save.")]
site-dev port="8899":
    ./scripts/site-dev.py {{port}}

# The simulation lab (`www/sim/`) draws JSON the scenario scripts export, so
# refreshing its numbers is re-running them — never hand-editing the data. The
# sim's compiled router does not rebuild itself (it is a Python extension), so
# reinstall it first or the page will show the last build's behaviour.
#
# The export is all-or-nothing. Every scenario writes into a scratch
# directory, and only when all of them have succeeded does that replace
# www/sim/data whole — results, and the `inputs.sha256` stamp
# (`scripts/sim-inputs-hash.py`) that `build-site.sh` checks to refuse
# publishing results computed from an older router. A run that stops halfway
# leaves the old data and the old stamp untouched, and a result from a removed
# scenario cannot linger beside a fresh stamp.
[doc("Re-run every showcase scenario and refresh www/sim/data (15-25 minutes).")]
sim-export:
    #!/usr/bin/env bash
    set -euo pipefail
    uv sync --group sim --reinstall-package wayfinder-py
    scratch="$(mktemp -d)"
    trap 'rm -rf "$scratch"' EXIT
    for s in failover captured_device mountain_relay satellite_relay coverage_per_relay crowded_lora battery_life jammer_map compromised_sweep scale; do
        uv run --group sim python "sim/scenarios/$s.py" --export "$scratch"
    done
    scripts/sim-inputs-hash.py > "$scratch/inputs.sha256"
    rm -f www/sim/data/*.json www/sim/data/inputs.sha256
    mv "$scratch"/* www/sim/data/

# The browser sandbox (design 42): the real router compiled to wasm, plus the JS
# glue the page imports. `cargo rustc --crate-type cdylib` rather than a
# `cdylib` in the crate's manifest, so a host build of the workspace does not
# link a shared library nobody loads. wasm-opt's -Oz is the size pass; the
# 600 KB gzipped budget is §3.6's, and the smoke run loads the optimised module
# the way the page will, which the host tests cannot. The page's own tests
# (its model, and its worker's protocol against this module) run last.
[doc("Build the browser sandbox's wasm module and JS glue into dist/sandbox.")]
sandbox-wasm out="dist/sandbox":
    #!/usr/bin/env bash
    set -euo pipefail
    cargo rustc --locked -p wayfinder-sandbox --lib --release --target {{ wasm_target }} --crate-type cdylib
    rm -rf "{{ out }}"
    wasm-bindgen --target web --no-typescript --out-dir "{{ out }}" \
        target/{{ wasm_target }}/release/wayfinder_sandbox.wasm
    wasm-opt -Oz "{{ out }}/wayfinder_sandbox_bg.wasm" -o "{{ out }}/wayfinder_sandbox_bg.wasm"
    gz=$(gzip -9c "{{ out }}/wayfinder_sandbox_bg.wasm" | wc -c)
    budget=$((600 * 1024))
    echo "sandbox-wasm: module is $((gz / 1024)) KiB gzipped (budget $((budget / 1024)) KiB)"
    if [ "$gz" -gt "$budget" ]; then
        echo "sandbox-wasm: over design 42 §3.6's size budget" >&2
        exit 1
    fi
    node libs/wayfinder-sandbox/web/smoke.mjs "{{ out }}"
    SANDBOX_DIR="{{ out }}" node --test libs/wayfinder-sandbox/web/*.test.mjs

[doc("Deploy the landing page to Cloudflare Pages (needs CLOUDFLARE_API_TOKEN).")]
site-deploy branch="main": site-build
    nix shell --inputs-from . nixpkgs#wrangler --command wrangler pages deploy dist/site \
        --project-name wayfinder-site \
        --branch {{ branch }} \
        --commit-dirty=true

# ---------------------------------------------------------------------------
# libs/wayfinder-py
# ---------------------------------------------------------------------------
#
# Its own `[workspace]` so the linkable-libpython requirement never leaks into
# the main host build. Run from its own directory rather than via `-p`.

[doc("Build the PyO3 extension crate.")]
build-py:
    cd libs/wayfinder-py && cargo build

[doc("Lint the PyO3 extension crate.")]
clippy-py:
    cd libs/wayfinder-py && cargo clippy --all-targets -- -D warnings

[doc("Remove the PyO3 extension crate's target directory.")]
clean-py:
    cd libs/wayfinder-py && cargo clean

# ---------------------------------------------------------------------------
# Embedded firmware
# ---------------------------------------------------------------------------
#
# Each board is an independent workspace, so each is built from its own
# directory. Cross-compiling for real silicon (rather than relying on `no_std`
# type-checking under the host target) is what catches a stray `std`-only
# dependency — e.g. one pulled in by a workspace default feature.

[doc("Build every board, plus the drivers no board links.")]
build-embedded: build-nrf52840 build-nrf52840-boot build-nrf52840-dongle build-stm32f411 build-wl55jc build-esp32c6 build-loose-drivers

[doc("Lint every board, plus the drivers no board links.")]
clippy-embedded: clippy-nrf52840 clippy-nrf52840-boot clippy-nrf52840-dongle clippy-stm32f411 clippy-wl55jc clippy-esp32c6 clippy-loose-drivers

# Reads the linked ELF, so it depends on the build rather than on clippy (which
# never links). Mirrors CI's `build-stack-budget`; see `scripts/stack-budget.py`
# for what it gates and why it gates task polls rather than frame size at large.
#
# **Every board is checked in `--release`, which is the profile that gets
# flashed.** The nRF boards used to be checked in `debug`, and the two profiles
# disagreed completely: rustc emitted `node::run`'s body as its own symbol in
# `debug`, leaving a 932-byte trampoline for the gate to find, while in
# `release` the body inlined wholesale into the poll and carried 72,908 bytes
# **before the changes on this branch** (it is 26,756 after them; see the
# budget note below).
# So the gate passed for as long as it has existed on an image nobody flashes,
# while the one that ships sat 5x over budget. Checking `debug` also measures the wrong inlining
# decisions generally; `opt-level` is what moves a frame between a transient
# call and a permanent reservation.
#
# **Every board is checked on CI's compiler, not the devShell's** (#178). What
# the gate measures is which copies the compiler chose to elide, and that is a
# property of the compiler: on one tree the devShell's nightly put the WL55's
# deepest chain at 49% of its stack and CI's 1.96 put it at 67%, so a local
# pass meant nothing. `_ci-rust` runs each recipe below on the toolchain CI's
# image carries -- kept in step with `FROM rust:1.100.1-slim` and its `rustup`
# lines in `containers/testenv.Dockerfile` -- and the recipes repeat CI's
# `build-stack-budget` commands rather than depending on the devShell's
# `build-*` ones.
[doc("Check every board image fits the stack the linker left it.")]
stack-budget: stack-budget-nrf52840 stack-budget-nrf52840-dongle stack-budget-stm32f411 stack-budget-wl55jc stack-budget-esp32c6

# Runs `cmd` in `dir` with CI's stable Rust first on `PATH`: the same channel as
# `containers/testenv.Dockerfile`'s `FROM rust:1.100.1-slim`, with the
# bare-metal targets and `llvm-tools-preview` it adds (`scripts/stack-budget.py`
# finds `llvm-objdump` through `rustc --print sysroot`). Built from the flake's
# locked `fenix` input on first use and cached in the store after, rather than
# put in the devShell, so a shell does not download a second toolchain it may
# never use. The release is `nix/rust-manifest.nix`'s.
#
# The recipes that build an image to flash go through this too (wf-pbkg). The
# gate says nothing about a board running another compiler's image: one tree's
# WL55 chain has differed by 3.4 KB between the two. The debug `build-*` and the
# `clippy-*` recipes stay on the devShell's toolchain, since nobody flashes what
# they produce.
[private]
[positional-arguments]
_ci-rust dir cmd:
    #!/usr/bin/env bash
    set -euo pipefail
    toolchain="$(nix build --impure --no-link --print-out-paths --expr '
      let
        fenix = (builtins.getFlake "{{justfile_directory()}}").inputs.fenix.packages.${builtins.currentSystem};
        manifest = import "{{justfile_directory()}}/nix/rust-manifest.nix";
      in
      fenix.combine [
        ((fenix.fromManifestFile manifest).withComponents [ "cargo" "rustc" "llvm-tools-preview" ])
        (fenix.targets.thumbv7em-none-eabihf.fromManifestFile manifest).rust-std
        (fenix.targets.thumbv7em-none-eabi.fromManifestFile manifest).rust-std
        (fenix.targets.riscv32imac-unknown-none-elf.fromManifestFile manifest).rust-std
      ]')"
    cd "$1"
    PATH="$toolchain/bin:$PATH" sh -c "$2"

# 18% rather than the default 8%, and the reason is structural rather than a
# concession. The 8% share models a task poll frame as *overhead* sitting on
# top of the body's own call chain, which holds while the poll is a trampoline.
# Here it is not: `node::run`'s body inlines into its poll end to end -- the
# compiled poll issues no calls at all -- so the poll frame *is* the body, and
# measuring it against a share meant for overhead compares two different
# things.
#
# What the budget has to establish instead is that the whole chain still fits.
# Worst-case nesting, measured off the release image:
#
#     poll frame                      26,756
#     Driver::run_with_mgmt           21,220
#     embassy_futures MaybeDone       14,436
#     wayfinder_auth verify_signature  5,236
#     ------------------------------ -------
#     worst case                      67,648   of a 164,016-byte region
#
# ~42% of the stack, and that sum is pessimistic (`MaybeDone` wraps
# `run_with_mgmt` rather than nesting beneath it). Re-derive it before raising
# this again; do not raise it to turn a pipeline green.
#
# **This number has moved twice and that is the real signal.** It is ten points
# of the region -- about 16 KB -- worth of bring-up locals -- identity, the link array, the USB device
# setup -- that only run once but are reserved for the node's life, because the
# body and the steady-state loop share one coroutine. Splitting bring-up from
# the run loop is the fix; raising this percentage is not, and a third increase
# should be spent on that instead.
#
# Built with a firmware key, as `stack-budget-esp32` is and for its reason:
# without one the image has no update path, and `footprint` measures this image.
[doc("Check the nRF52840-DK image's stack budget.")]
stack-budget-nrf52840: (_ci-rust "bins/wayfinder-nrf52840" "WAYFINDER_FIRMWARE_KEY=\"${WAYFINDER_FIRMWARE_KEY:-" + dummy_firmware_key + "}\" cargo build --release --locked && python3 ../../scripts/stack-budget.py target/thumbv7em-none-eabihf/release/wayfinder-nrf52840 --memory-x memory.x --chip nrf52840 --task-poll-pct 18")

[doc("Check the nRF52840 dongle image's stack budget.")]
stack-budget-nrf52840-dongle: (_ci-rust "bins/wayfinder-nrf52840-dongle" "cargo build --release --locked && python3 ../../scripts/stack-budget.py target/thumbv7em-none-eabihf/release/wayfinder-nrf52840-dongle --memory-x memory.x --chip nrf52840 --task-poll-pct 18")

[doc("Check the NUCLEO-F411RE image's stack budget.")]
stack-budget-stm32f411: (_ci-rust "bins/wayfinder-stm32f411" "cargo build --release --locked && python3 ../../scripts/stack-budget.py target/thumbv7em-none-eabihf/release/wayfinder-stm32f411 --memory-x memory.x --chip stm32f411re")

# `--task-poll-pct 12` rather than the 8% default, from measurements: this
# board's stack region (37,968 bytes) is under a quarter of the nRF52840's, so
# 8% would leave the `main` task's 2,788-byte poll only 249 bytes of room. 12%
# leaves room for ordinary growth while still catching a regression like the
# 6,820-byte poll this board once had. The node-lifetime polls plus the deepest
# transient chain peak near 17.5 KB, ~54% margin. Keep CI's step in step.
[doc("Static stack-budget check for the NUCLEO-WL55JC firmware.")]
stack-budget-wl55jc: (_ci-rust "bins/wayfinder-wl55jc" "cargo build --release --locked && python3 ../../scripts/stack-budget.py target/thumbv7em-none-eabi/release/wayfinder-wl55jc --memory-x memory.x --chip stm32wl55jc --task-poll-pct 12")

# The loose drivers build into the root target directory, so `clean-workspace`
# already covers them.
#
# Unlike `build-embedded`, this includes the Xtensa boards: building them needs
# the fork, but their clean recipes do not, and their targets are the largest in
# the repo (~2 GB each).
[doc("Remove every board workspace's target directory.")]
clean-embedded: clean-esp32 clean-esp32s3
    cd bins/wayfinder-nrf52840 && cargo clean
    cd bins/wayfinder-nrf52840-boot && cargo clean
    cd bins/wayfinder-nrf52840-dongle && cargo clean
    cd bins/wayfinder-stm32f411 && cargo clean
    cd bins/wayfinder-wl55jc && cargo clean
    cd bins/wayfinder-esp32c6 && cargo clean

[doc("Build the nRF52840-DK (PCA10056) firmware.")]
build-nrf52840:
    cd bins/wayfinder-nrf52840 && cargo build --locked

# The profile and the compiler that are actually flashed, as in
# `stack-budget-nrf52840`, which adds a dummy firmware key when the environment
# has none. `build-nrf52840` stays on `debug` because that
# is what CI's cross-compile check wants -- a fast type-and-link check of the
# bare-metal target.
[doc("Build the nRF52840-DK firmware in release, as flashed.")]
build-nrf52840-release: (_ci-rust "bins/wayfinder-nrf52840" "cargo build --release --locked")

[doc("Lint the nRF52840-DK firmware.")]
clippy-nrf52840:
    cd bins/wayfinder-nrf52840 && cargo clippy --locked -- -D warnings

# The bootloader first: the application links at 0x7000 and runs only behind
# it. Its runner is `probe-rs download`, which returns; the application's is
# `probe-rs run`, which resets the part (starting the bootloader, which jumps
# to the application) and attaches RTT. Once a DK has the bootloader,
# `flash-nrf52840-app` reflashes the application alone; this recipe is for a
# blank DK or one still on the pre-A/B layout.
[doc("Flash the nRF52840-DK: its bootloader, then the firmware (attaches RTT).")]
flash-nrf52840: (_ci-rust "bins/wayfinder-nrf52840-boot" "cargo run --release --locked") flash-nrf52840-app

[doc("Flash the nRF52840-DK's firmware alone, behind the bootloader it already has.")]
flash-nrf52840-app: _blank-nrf52840-boot-state (_ci-rust "bins/wayfinder-nrf52840" "cargo run --release --locked")

# An update that was not confirmed leaves the bootloader ready to put the old
# image back at the next reset, over the one just flashed (wf-xa8y). Writing the
# file erases the whole state page, which reads as "boot what is there".
_blank-nrf52840-boot-state:
    probe-rs download --chip nRF52840_xxAA --non-interactive --binary-format hex \
        libs/wayfinder-hil/fixtures/nrf52840-blank-boot-state.hex

# Its own workspace so the application's `embassy-nrf` features never unify into
# it (design 31 §10). Its `build.rs` reads the DK's `memory.x` for its linker
# script, so the two images cannot disagree on the layout.
[doc("Build the nRF52840-DK's embassy-boot bootloader.")]
build-nrf52840-boot:
    cd bins/wayfinder-nrf52840-boot && cargo build --locked

[doc("Lint the nRF52840-DK's embassy-boot bootloader.")]
clippy-nrf52840-boot:
    cd bins/wayfinder-nrf52840-boot && cargo clippy --locked -- -D warnings

# Building both nRF boards is what proves `libs/wayfinder-nrf` still serves both
# rather than having drifted onto one.
[doc("Build the nRF52840 dongle (PCA10059) firmware.")]
build-nrf52840-dongle:
    cd bins/wayfinder-nrf52840-dongle && cargo build --locked

[doc("Build the nRF52840 dongle firmware in release, as flashed.")]
build-nrf52840-dongle-release: (_ci-rust "bins/wayfinder-nrf52840-dongle" "cargo build --release --locked")

# Over USB DFU, so hold the reset button until LD2 pulses red first; see
# `bins/wayfinder-nrf52840-dongle/runner.sh`.
[doc("Flash the nRF52840 dongle over its bootloader's USB DFU.")]
flash-nrf52840-dongle: (_ci-rust "bins/wayfinder-nrf52840-dongle" "cargo run --release --locked")

[doc("Lint the nRF52840 dongle firmware.")]
clippy-nrf52840-dongle:
    cd bins/wayfinder-nrf52840-dongle && cargo clippy --locked -- -D warnings

# `--release` is not optional here: 512 KB of flash doesn't fit the crypto stack
# unoptimized.
[doc("Build the NUCLEO-F411RE firmware.")]
build-stm32f411: (_ci-rust "bins/wayfinder-stm32f411" "cargo build --release --locked")

[doc("Flash the NUCLEO-F411RE (attaches RTT).")]
flash-stm32f411: (_ci-rust "bins/wayfinder-stm32f411" "cargo run --release --locked")

[doc("Lint the NUCLEO-F411RE firmware.")]
clippy-stm32f411:
    cd bins/wayfinder-stm32f411 && cargo clippy --release --locked -- -D warnings

# `--release` is not optional here either, for a sharper reason than the F411's:
# `opt-level = "z"` with fat LTO is what keeps this image inside 256 KB of flash
# at all (design 25 4.1, where the unoptimized figure is 333 KB). A debug build
# is not a smaller version of what ships.
[doc("Build the NUCLEO-WL55JC firmware.")]
build-wl55jc: (_ci-rust "bins/wayfinder-wl55jc" "cargo build --release --locked")

[doc("Flash the NUCLEO-WL55JC (attaches RTT).")]
flash-wl55jc: (_ci-rust "bins/wayfinder-wl55jc" "cargo run --release --locked")

# `--examples` too: `hil_reyax_echo` is built only by a hardware test, so this
# is the one place that keeps it compiling. Built without
# `WAYFINDER_LORA_FREQUENCY_HZ`, which that image treats as "never transmit".
[doc("Lint the NUCLEO-WL55JC firmware.")]
clippy-wl55jc:
    cd bins/wayfinder-wl55jc && cargo clippy --release --locked --lib --bins --examples -- -D warnings

# The ESP32-C6: the one Espressif board in these aggregates, because it is the
# one on an upstream target (`riscv32imac-unknown-none-elf`, from fenix) rather
# than the Xtensa fork the ESP32 and S3 recipes further down need. Plain
# `cargo`, not `esp-cargo`.
[doc("Build the ESP32-C6 (RISC-V) firmware.")]
build-esp32c6:
    cd bins/wayfinder-esp32c6 && cargo build --locked

[doc("Lint the ESP32-C6 firmware and the shared ESP board support.")]
clippy-esp32c6:
    cd bins/wayfinder-esp32c6 && cargo clippy --locked --all-targets -- -D warnings

# The 8% and 60% defaults. No `memory.x`: the stack is cpu0's from `linkall.x`,
# as on the Xtensa ESPs, and `--chip esp32c6` selects the RISC-V parser.
# Measured off the release image this recipe builds, on CI's stable rustc (no
# mesh medium yet; the devShell's nightly lands within ~2 KB of these):
#
#     main task poll frame                736    0.2% of a 363,372-byte region
#     deepest chain under it             24,544    7% (default --chain-pct 60)
#       poll                                736
#       run_once_with_mgmt                1,920
#       handle_router                    13,184
#       verify_signature                  5,264
#       curve25519 below it               3,440
#     Driver::restore                    10,256   bring-up only, not on the chain
#     Driver::init_with_capacities        9,792   bring-up only
#     identity::resolve                   9,696   bring-up only
#
# About a third smaller than the Xtensa boards' chain (36,384 on the ESP32),
# mostly `handle_router` (22,240 there); the cause is codegen and has not been
# established. Re-derive this before raising either percentage.
[doc("Check the ESP32-C6 image's stack budget.")]
stack-budget-esp32c6: (_ci-rust "bins/wayfinder-esp32c6" "cargo build --release --locked && python3 ../../scripts/stack-budget.py target/riscv32imac-unknown-none-elf/release/wayfinder-esp32c6 --chip esp32c6")

# Every board CI builds, measured from the images `stack-budget` just linked
# and held to `scripts/footprint-budget.toml`, as CI's `build-stack-budget`
# does. The report lands in `target/footprint.json`.
#
# Local numbers are for finding out where bytes went, by comparing two local
# builds (`just footprint-diff`). They are not comparable with CI's:
# dependencies' panic locations embed `$CARGO_HOME`. For CI's numbers at a commit, download that run's `footprint` artifact
# (`gh run download <run-id> -n footprint`).
[doc("Measure every board image's footprint and check it against its budget.")]
footprint: stack-budget
    #!/usr/bin/env bash
    set -euo pipefail
    rm -rf target/footprint
    for spec in nrf52840:thumbv7em-none-eabihf nrf52840-dongle:thumbv7em-none-eabihf stm32f411:thumbv7em-none-eabihf wl55jc:thumbv7em-none-eabi esp32c6:riscv32imac-unknown-none-elf; do
      board="${spec%%:*}"
      triple="${spec#*:}"
      python3 scripts/footprint.py measure "bins/wayfinder-$board/target/$triple/release/wayfinder-$board" --board "$board" --out "target/footprint/$board.json"
    done
    python3 scripts/footprint.py report target/footprint --out target/footprint.json --commit "$(git rev-parse HEAD)"
    python3 scripts/footprint.py check target/footprint.json

[doc("Compare two footprint reports (from `just footprint` or CI's artifact).")]
footprint-diff base head:
    python3 scripts/footprint.py diff {{ base }} {{ head }}

# Over the on-die USB-Serial-JTAG, as on the S3: one cable for flashing and,
# afterwards, the management API. `--monitor` shows that API's binary framing,
# not logs; read those with `wayfinderctl --serial <port> logs`.
[doc("Flash the ESP32-C6 over its native USB port.")]
flash-esp32c6: (_ci-rust "bins/wayfinder-esp32c6" "cargo run --release --locked")

# `blue`'s nRF backend is unwired: both nRF boards moved to 802.15.4, which
# contends with BLE for the same RADIO peripheral, so nothing links
# `NrfBleLink` or the SoftDevice any more. Building it here keeps it from
# rotting unnoticed — the host (BlueZ) half of `blue` is still very much in
# use by `bins/wayfinder-tap` and is covered by the workspace build.
#
# This used to cover `nrf-ieee802154`, for the mirror-image reason.
[doc("Cross-compile the embedded drivers no board currently links.")]
build-loose-drivers:
    cargo build --locked -p blue --no-default-features \
        --features hardware,softdevice-log --target {{ bare_metal_target }}

[doc("Lint the embedded drivers no board currently links.")]
clippy-loose-drivers:
    cargo clippy --locked -p blue --no-default-features \
        --features hardware,softdevice-log --target {{ bare_metal_target }} -- -D warnings

# ---------------------------------------------------------------------------
# ESP32 (Xtensa) toolchain
# ---------------------------------------------------------------------------
#
# The one board family whose compiler the devShell cannot provide: Xtensa has
# no *usable* upstream LLVM backend. Stock nightly lists the Xtensa targets and,
# as of rustc 1.99 / LLVM 23, carries a partial backend — but it knows no
# `esp32s3` CPU and cannot lower a float constant, so it fails inside
# `compiler_builtins`. The compiler is Espressif's rustc fork, which `espup`
# installs into `$HOME` as a prebuilt tarball. (Nix builds the same release for
# the HIL archive from `nix/esp-toolchain`; this section is the devShell's
# copy.) flake.nix's `espupWrapped` comment carries the full reasoning,
# including why `rustup` is deliberately absent from PATH and why a build runs
# through `esp-cargo` instead of `cargo +esp`.
#
# These recipes are therefore *not* part of `just ci`, and never will be: they
# download ~2 GB from GitHub and write outside the repo. Run `esp-toolchain`
# once per machine; `esp-check` afterwards to confirm the fork can actually
# execute here (on NixOS that is a question about nix-ld, not about Rust).
#
# The two Xtensa parts there are boards for, rather than espup's `all`
# default: the RISC-V ESP32s need none of this. The C6's target ships with the
# ordinary fenix toolchain (`build-esp32c6`); the C3's would need a custom
# target spec instead (wf-dq4i).

# Xtensa targets to install the fork for. The RISC-V parts do not belong here.
esp_targets := "esp32,esp32s3"

# The fork release, pinned to the one `nix/esp-toolchain` builds the HIL
# archive's images with, so a board built by hand and the same board built by
# Nix come from one compiler. Bump the two together.
esp_toolchain_version := "1.97.0.0"

# Bare-metal target triple for the original ESP32 (Xtensa LX6). `no_std`; the
# `std` counterpart would be `xtensa-esp32-espidf`, which additionally needs
# ESP-IDF and the `ldproxy`/`esp-idf-sys` machinery the devShell also carries.
esp_target := "xtensa-esp32-none-elf"

[doc("Install the Xtensa Rust toolchain for the ESP32s (~2 GB, writes to $HOME).")]
esp-toolchain:
    espup install --targets {{ esp_targets }} --toolchain-version {{ esp_toolchain_version }}

[doc("Update the installed Xtensa Rust toolchain in place.")]
esp-toolchain-update:
    espup update --targets {{ esp_targets }} --toolchain-version {{ esp_toolchain_version }}

[doc("Remove the Xtensa Rust toolchain and Espressif tools from $HOME.")]
esp-toolchain-clean:
    espup uninstall

# Running the fork at all is the check worth having: the tarball unpacking
# successfully says nothing about whether its FHS binaries execute on this host
# (on NixOS that is a nix-ld question), and a target-list that names
# `xtensa-esp32-none-elf` is what separates the fork from the stock rustc that
# `cargo` otherwise means in this shell.
#
# It stops there on purpose — `build-esp32` below is the end-to-end check. The
# fork ships *no prebuilt `core`* for the Xtensa bare-metal targets, so a listed
# target is not a buildable one until `build-std` compiles the sysroot from
# `rust-src` (see `bins/wayfinder-esp32/.cargo/config.toml`).
[doc("Verify the Xtensa toolchain runs here and knows the ESP32 target.")]
esp-check:
    esp-env rustc --version --verbose
    esp-env rustc --print target-list | grep -qx {{ esp_target }}
    @echo "{{ esp_target }}: available"

# ---------------------------------------------------------------------------
# ESP32 firmware
# ---------------------------------------------------------------------------
#
# Its own section rather than joining `build-embedded`/`clippy-embedded`: those
# aggregates are reached by `just ci`, and this board's compiler is not the
# workspace toolchain but a fork installed out of band by `esp-toolchain` above.
# Folding it in would make the full local gate fail on every machine that has
# not spent the ~2 GB. CI checks the board in a job of its own, `build-xtensa`.
# Run these explicitly while working on the board; the `no_std` crates it will eventually link are covered
# by the root workspace either way.
#
# `esp-cargo` rather than `cargo` throughout, for the reason flake.nix's
# `espupWrapped` comment gives: `cargo +esp` needs a rustup this shell
# deliberately does not have on PATH.

[doc("Build the ESP32 (Xtensa LX6) firmware.")]
build-esp32:
    cd bins/wayfinder-esp32 && esp-cargo build --locked

[doc("Lint the ESP32 firmware.")]
clippy-esp32:
    cd bins/wayfinder-esp32 && esp-cargo clippy --locked --all-targets -- -D warnings

# Stands in for a firmware signing key where a check needs the update path
# compiled in and will never verify an image. Any 64 hex digits do.
dummy_firmware_key := "abababababababababababababababababababababababababababababababab"

# The same gate as `stack-budget` above, for the Xtensa image, and outside that
# aggregate for the reason this section is: `just ci` has no Xtensa toolchain.
# CI runs this gate through Nix (`xtensaCheck` in nix/firmware.nix; keep the
# two in step). `--release`, the profile `flash-esp32` flashes. There is no
# `memory.x`; the stack is cpu0's, from `linkall.x`'s symbols, which is where
# `esp-rtos` runs its main task and so every embassy task poll.
#
# The 8% default. This was 24% while `main`'s body, inlined into its
# `TaskStorage::poll`, carried `Driver::restore`'s ~16 KB `OgmAuth` temporary
# and `identity::resolve`'s buffers for the node's life. With both kept out
# of line the poll frame is overhead again, which is what the default share
# models. Measured off the release image, with a firmware key:
#
#     main task poll frame                896    1% of a 104,248-byte region
#     deepest chain under it             36,752   35% (default --chain-pct 60)
#       poll                                896
#       run_once_with_mgmt closure        4,672
#       handle_router                    22,400
#       verify_signature                  5,376
#     Driver::restore                    20,544   bring-up only, not on the chain
#     Driver::init_with_capacities        9,696   bring-up only
#     identity::resolve                   5,168   bring-up only
#
# It was 22,480 and 57,872 (55%) while `restore` and `resolve` inlined into the
# poll. A poll frame back over 8% most likely means a bring-up call inlined
# again: find it with `--top` and keep it out of line.
#
# The chain is the number to watch. Do not raise either percentage to turn
# this green without re-deriving that table.
#
# Built with a firmware key, a dummy one unless the environment names one:
# without it the update path is compiled out (`FIRMWARE_KEY` in the board's
# `main.rs`), and the gate would pass an image nobody updates.
[doc("Check the ESP32 image's stack budget (needs just esp-toolchain).")]
stack-budget-esp32:
    cd bins/wayfinder-esp32 && \
        WAYFINDER_FIRMWARE_KEY="${WAYFINDER_FIRMWARE_KEY:-{{ dummy_firmware_key }}}" \
        esp-cargo build --locked --release
    cd bins/wayfinder-esp32 && esp-env python3 ../../scripts/stack-budget.py \
        target/xtensa-esp32-none-elf/release/wayfinder-esp32 --chip esp32

# `espflash` over the USB-serial bridge, then stays attached to the same UART the
# firmware prints on — the ESP32 equivalent of `probe-rs run` on the Cortex-M
# boards, and the only way to observe this image. Needs the board plugged in.
[doc("Flash the ESP32 over USB and monitor its output.")]
flash-esp32:
    cd bins/wayfinder-esp32 && esp-cargo run --locked --release

# A plain `rm` rather than `esp-cargo clean`, which would refuse to run without
# the fork installed — and `just clean` reaches this on every host.
[doc("Remove the ESP32 firmware's target directory.")]
clean-esp32:
    rm -rf bins/wayfinder-esp32/target

# ---------------------------------------------------------------------------
# ESP32-S3 firmware
# ---------------------------------------------------------------------------
#
# The same fork and the same posture as the ESP32 above — outside `just ci`,
# `esp-cargo` throughout — for the second Xtensa part. `libs/wayfinder-esp`,
# the board support every ESP board shares, is linted by `clippy-esp32c6`
# (whose workspace owns it, so CI covers it), not here.

[doc("Build the ESP32-S3 (Xtensa LX7) firmware.")]
build-esp32s3:
    cd bins/wayfinder-esp32s3 && esp-cargo build --locked

[doc("Lint the ESP32-S3 firmware.")]
clippy-esp32s3:
    cd bins/wayfinder-esp32s3 && esp-cargo clippy --locked --all-targets -- -D warnings

# The ESP32's gate and defaults, on the S3's image. It has well over twice the
# stack, so the same chain is a far smaller share. Measured off the release
# image (no mesh medium yet):
#
#     main task poll frame                864    0.4% of a 246,656-byte region
#     deepest chain under it             36,352   15% (default --chain-pct 60)
#
# The same call chain as the ESP32's, within a few dozen bytes (34% there), as
# it should be: one driver, one management handler. The headroom is what a bigger capacity profile would
# spend; re-derive this before raising either percentage.
[doc("Check the ESP32-S3 image's stack budget (needs just esp-toolchain).")]
stack-budget-esp32s3:
    cd bins/wayfinder-esp32s3 && esp-cargo build --locked --release
    cd bins/wayfinder-esp32s3 && esp-env python3 ../../scripts/stack-budget.py \
        target/xtensa-esp32s3-none-elf/release/wayfinder-esp32s3 --chip esp32s3

# Over the on-die USB-Serial-JTAG: one cable for flashing and, afterwards, the
# management API. `--monitor` shows that API's binary framing, not logs; read
# those with `wayfinderctl --serial <port> logs`.
[doc("Flash the ESP32-S3 over its native USB port.")]
flash-esp32s3:
    cd bins/wayfinder-esp32s3 && esp-cargo run --locked --release

# A plain `rm` rather than `esp-cargo clean`, which would refuse to run without
# the fork installed — and `just clean` reaches this on every host.
[doc("Remove the ESP32-S3 firmware's target directory.")]
clean-esp32s3:
    rm -rf bins/wayfinder-esp32s3/target

# ---------------------------------------------------------------------------
# Python test suite
# ---------------------------------------------------------------------------

# The wayfinder-shark Lua dissector via tshark, and the wayfinder-py extension
# module. `uv run` resolves against the `.venv` `uv sync` builds, not the system
# interpreter.
[doc("Run the pytest suite.")]
test-pytest:
    uv sync --locked
    uv run pytest

# ---------------------------------------------------------------------------
# Formatting and linting
# ---------------------------------------------------------------------------

# Prefer this over `cargo fmt` — the pre-commit hook runs the same thing.
[doc("Format everything (Rust and otherwise) via treefmt.")]
fmt:
    nix fmt

[doc("Verify formatting and the flake without rewriting files.")]
fmt-check:
    nix --extra-experimental-features "nix-command flakes" flake check

[doc("Run every non-Rust lint.")]
lint: lint-protos lint-beans

# The `COMMENTS` rule is what enforces CLAUDE.md's "every message, field, oneof
# and enum value is documented".
[doc("Lint the management-API protobuf definitions.")]
lint-protos:
    cd libs/wayfinder-protos && buf lint

# The second half fails when a test is still marked failing (`known_bug`) for a
# bean that is completed or scrapped.
[doc("Lint the backlog: links between beans, and tests marked as known bugs.")]
lint-beans:
    beans check
    python3 scripts/bean-tests.py check

[doc("List the open beans that have tests marked as known bugs.")]
bean-tests:
    @python3 scripts/bean-tests.py list

# ---------------------------------------------------------------------------
# Fuzzing
# ---------------------------------------------------------------------------
#
# `cargo-fuzz` targets are not unit tests and are in no `nextest` run; they need
# an explicit, open-ended invocation. Nightly-only.

[doc("Run one fuzz target for a bounded time, e.g. `just fuzz wayfinder parse_frame 60`.")]
fuzz crate target seconds="60":
    cd libs/{{ crate }}/fuzz && cargo fuzz run {{ target }} -- -max_total_time={{ seconds }}

# Each `libs/*/fuzz` is its own workspace with its own target directory, and a
# fuzzing run leaves the largest artifacts in the repo behind there.
[doc("Remove every fuzz workspace's target directory.")]
clean-fuzz:
    #!/usr/bin/env bash
    set -euo pipefail
    for dir in libs/*/fuzz; do
        (cd "$dir" && cargo clean)
    done

[doc("List every available fuzz target, by crate.")]
fuzz-list:
    #!/usr/bin/env bash
    set -euo pipefail
    for dir in libs/*/fuzz; do
        crate=$(basename "$(dirname "$dir")")
        echo "== ${crate} =="
        (cd "$dir" && cargo fuzz list)
    done
