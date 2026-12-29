# Bump together with `nix/rust-manifest.nix` and `containers/Dockerfile`.
FROM rust:1.100.1-slim

# Install system dependencies (including protoc)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        protobuf-compiler \
        curl \
        pkg-config \
        libdbus-1-dev \
        unzip \
        git \
    && rm -rf /var/lib/apt/lists/*

# `scripts/ci-input-hash.py` reads the checkout with `git ls-files`, so a job
# can skip when its inputs already passed. The runner's helper container clones
# the repository, so its owner need not match whoever runs the job, and git
# refuses such a repository unless it is marked safe.
RUN git config --system --add safe.directory '*'

# Install the LLVM tools preview required for coverage
RUN rustup component add llvm-tools-preview
RUN rustup component add clippy

# Bare-metal target for the embedded (`no_std`) crates (see build-embedded in
# .github/workflows/ci.yml) — Tier 2 with prebuilt core/alloc, so no nightly required.
# Cortex-M4F: the nRF52840 boards and the STM32F411.
RUN rustup target add thumbv7em-none-eabihf

# The **soft-float** sibling, for bins/wayfinder-wl55jc. The STM32WL55's
# Cortex-M4 has no FPU, so this is a genuinely different target rather than a
# variant of the one above — that board built against `eabihf` produces an image
# that links and then HardFaults on its first float. Kept in step with
# `bareMetalSoftFloatTarget` in flake.nix.
RUN rustup target add thumbv7em-none-eabi

# The ESP32-C6's RISC-V core, for bins/wayfinder-esp32c6: the one Espressif part
# on an upstream target, so it builds here like the Cortex-M boards (the Xtensa
# ESP32/S3 need Espressif's rustc fork and are not in this image). Kept in step
# with `espRiscvTarget` in flake.nix.
RUN rustup target add riscv32imac-unknown-none-elf

# Browser target for `bins/wayfinder-web`: cargo-leptos builds that crate twice,
# once for the host (the axum server) and once for wasm (the hydration bundle).
RUN rustup target add wasm32-unknown-unknown

# Install cargo-nextest and cargo-llvm-cov binaries using pre-compiled installers
# (Much faster than running `cargo install` inside the Dockerfile)
RUN curl -L --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh | bash

RUN cargo binstall -y cargo-nextest
RUN cargo binstall -y cargo-llvm-cov
RUN cargo binstall -y sccache
# Builds/installs the libs/wayfinder-py extension module before the pytest job
# imports it (see test-python in .github/workflows/ci.yml).
RUN cargo binstall -y maturin
RUN cargo binstall -y cargo-ndk
RUN cargo binstall -y flip-link
# The web dashboard's build driver. `wasm-bindgen-cli` is pinned exactly: it
# refuses to run when its version differs from the `wasm-bindgen` crate's, so it
# tracks the `=0.2.126` in bins/wayfinder-web/Cargo.toml and the devShell's
# `wasm-bindgen-cli_0_2_126`. Bump all three together.
RUN cargo binstall -y cargo-leptos
RUN cargo binstall -y wasm-bindgen-cli@0.2.126

# Ensure protoc is globally accessible (usually /usr/bin/protoc via apt)
ENV PROTOC=/usr/bin/protoc

# Python + tshark for the wayfinder-shark Lua dissector integration tests
# (libs/wayfinder-shark/tests). DEBIAN_FRONTEND=noninteractive keeps the
# wireshark-common debconf prompt (setuid dumpcap for non-root capture) from
# blocking the build; we only read pcaps, so the default (no) is fine.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        tshark \
    && rm -rf /var/lib/apt/lists/*

# `uv` drives the Python side from here on (see root pyproject.toml/uv.lock):
# `uv sync` resolves+installs pytest and every other dev tool, and builds
# `libs/wayfinder-py` (a uv workspace member) from source via maturin.
# Installed system-wide (not into a venv itself) so it's on PATH for the
# unprivileged `ci` user; --break-system-packages is required because Debian
# marks the base interpreter externally-managed (PEP 668).
RUN pip3 install --no-cache-dir --break-system-packages uv

# Unprivileged user for the dissector tests. tshark refuses to load
# `-X lua_script:` dissectors when running as root ("Running as user root ...
# This could be dangerous."), which leaves the wayfinder.* fields unregistered
# and fails the suite. The image's default user stays root (cargo jobs clone and
# build as root); only the pytest job drops to this user via `runuser`.
RUN useradd --create-home --shell /bin/bash ci
