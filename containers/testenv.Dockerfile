# Bump together with `nix/rust-manifest.nix` and `containers/Dockerfile`.
FROM rust:1.100.1-slim

# Install system dependencies (including protoc)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        protobuf-compiler \
        ca-certificates \
        curl \
        pkg-config \
        libdbus-1-dev \
        unzip \
        xz-utils \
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

# Prebuilt tools, each one pinned release checked against its hash before it is
# unpacked, and fetched with retries because GitHub answers 503 now and then.
# For x86_64 only, like the runners these jobs use. To bump one, change its
# version and its hash.
#
# `wasm-bindgen` is what `cargo-leptos` runs to build the web dashboard. It
# refuses to run when its version differs from the `wasm-bindgen` crate's, so it
# tracks the `=0.2.126` in bins/wayfinder-web/Cargo.toml, the devShell's
# `wasm-bindgen-cli_0_2_126` and containers/Dockerfile. Bump all four together.
RUN <<'EOF'
set -eu

archive=$(mktemp)
install_bin() { # <name> <sha256> <url>: that one file of the archive
    curl --proto '=https' --tlsv1.2 -fsSL --retry 8 --retry-all-errors -o "$archive" "$3"
    echo "$2  $archive" | sha256sum -c -
    tar -xf "$archive" -C /usr/local/bin --no-same-owner --transform='s,.*/,,' --wildcards "*$1"
    test -x "/usr/local/bin/$1"
}

github=https://github.com
install_bin cargo-nextest 4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31 \
    "$github/nextest-rs/nextest/releases/download/cargo-nextest-0.9.154/cargo-nextest-0.9.154-x86_64-unknown-linux-gnu.tar.gz"
install_bin cargo-llvm-cov d01fe75620737e7319bedcee93cd3a44d312ed0c0702cff6d4ea3e1a1f98b482 \
    "$github/taiki-e/cargo-llvm-cov/releases/download/v0.9.4/cargo-llvm-cov-x86_64-unknown-linux-gnu.tar.gz"
install_bin sccache 14a7dbbc66390341a5107c442d01e2c79b384d9730eaa5e480c7fbb75133fecb \
    "$github/mozilla/sccache/releases/download/v0.23.0/sccache-v0.23.0-x86_64-unknown-linux-musl.tar.gz"
install_bin flip-link cc734ee2a84a2711c3f1ae8b660b1bb3bf65b306479b8d443ed28fd8bb706171 \
    "$github/knurling-rs/flip-link/releases/download/v0.1.12/flip-link-x86_64-unknown-linux-gnu.tar.xz"
install_bin cargo-leptos 469f02126c31c48d281d65bd095d518e8e99ac424685a170f1b9b551e36e764c \
    "$github/leptos-rs/cargo-leptos/releases/download/v0.3.14/cargo-leptos-x86_64-unknown-linux-gnu.tar.gz"
install_bin wasm-bindgen 064948d58e2d6c0a745216477a639ba696216d6309aaa902939d1b865b1d869d \
    "$github/wasm-bindgen/wasm-bindgen/releases/download/0.2.126/wasm-bindgen-0.2.126-x86_64-unknown-linux-musl.tar.gz"
rm "$archive"
EOF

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
RUN pip3 install --no-cache-dir --break-system-packages uv==0.14.0

# Unprivileged user for the dissector tests. tshark refuses to load
# `-X lua_script:` dissectors when running as root ("Running as user root ...
# This could be dangerous."), which leaves the wayfinder.* fields unregistered
# and fails the suite. The image's default user stays root (cargo jobs clone and
# build as root); only the pytest job drops to this user via `runuser`.
RUN useradd --create-home --shell /bin/bash ci
