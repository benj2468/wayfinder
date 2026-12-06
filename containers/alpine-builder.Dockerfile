# syntax=docker/dockerfile:1
#
# Build environment for the musl deployment: `wayfinder-tap` and
# `wayfinder-ctl` for a host running Alpine (or another musl distribution),
# such as a small aarch64 router board. The glibc binaries every other path
# produces (containers/Dockerfile, the Nix packages) do not run there.
#
# Built natively for the container runtime's own architecture rather than
# cross-compiled: an Apple-silicon Mac and CI's arm64 runner both run
# linux/arm64 Alpine without emulation, so there is no sysroot to assemble.
#
# The result is **fully static** — Rust's musl target links statically, libdbus
# is compiled from source for it (libs/blue/Cargo.toml) and sqlite is
# `bundled` — so the host needs no packages at all to run it, and any musl or
# glibc Linux of the same architecture can. Only `bluez` (the daemon, reached
# over D-Bus) is needed, and only for a BLE link. CI asserts it stays static.
#
# Pinned to an Alpine release so the C toolchain the vendored libraries build
# with does not move under a PR; nothing at runtime depends on which.
#
# Driven by `scripts/alpine-build.sh`; see it for the two callers.
FROM rust:1.96-alpine3.22

# protoc for prost-build's codegen in wayfinder-protos; build-base for the C
# that `ring`, the bundled sqlite and the vendored libdbus compile (and for
# `readelf`, which CI's static check uses). bash, git and python3 are for
# scripts/ci-cached.sh, which CI runs in here.
RUN apk add --no-cache \
    bash \
    build-base \
    musl-dev \
    pkgconf \
    protobuf-dev \
    git \
    python3 \
    sccache
ENV PROTOC=/usr/bin/protoc

# Alpine's gcc defaults to `-moutline-atomics` on aarch64, compiling each atomic
# into a call to a libgcc helper (`__aarch64_ldadd4_sync`, ...). Rust's musl
# target links statically with `-nodefaultlibs`, so libgcc is never searched and
# the vendored libdbus (see libs/blue/Cargo.toml) fails to link. Inline
# atomics need ARMv8.1 LSE no more than the helpers did: they emit the
# baseline LL/SC sequence. Read by the `cc` crate for this target only, so an
# x86_64 build of this image ignores it.
ENV CFLAGS_aarch64_unknown_linux_musl=-mno-outline-atomics

# The repository is bind-mounted, owned by a uid that is not this container's,
# and git refuses to read such a tree without this. ci-input-hash.py reads it.
RUN git config --global --add safe.directory '*'

WORKDIR /workspace
