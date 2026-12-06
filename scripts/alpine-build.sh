#!/usr/bin/env bash
# Run a command in the Alpine (musl) build container, with the repository
# mounted at /workspace and cargo's output in target/alpine/.
#
#   alpine-build.sh <command...>
#
# The one place both callers go through, so the local build and CI's
# `build-alpine` job cannot drift apart: `just alpine-binaries` builds the
# release binaries to copy onto a board, and CI builds and smoke-runs them on
# every PR. See containers/alpine-builder.Dockerfile for why the image looks
# the way it does.
#
# sccache is used when the environment carries the R2 bucket's variables (as
# CI's sccache action leaves them); otherwise the build is uncached apart from
# cargo's own incremental state in the mounted target directory.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$here")"
image=wayfinder-alpine-builder

docker build -q -f "$root/containers/alpine-builder.Dockerfile" -t "$image" "$root/containers" >/dev/null

env_args=(-e CARGO_TARGET_DIR=/workspace/target/alpine)
if [[ -n "${SCCACHE_BUCKET:-}" ]]; then
  env_args+=(-e RUSTC_WRAPPER=sccache -e CARGO_INCREMENTAL=0)
  for var in SCCACHE_BUCKET SCCACHE_ENDPOINT SCCACHE_REGION AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do
    env_args+=(-e "$var")
  done
fi
# ci-cached.sh's pass markers, when CI points it at a directory in the checkout.
if [[ -n "${CI_PASS_DIR:-}" ]]; then
  env_args+=(-e "CI_PASS_DIR=/workspace/${CI_PASS_DIR#"$root"/}" -e CI_JOB_NAME)
fi

exec docker run --rm \
  -v "$root":/workspace \
  -v wayfinder-alpine-cargo-registry:/usr/local/cargo/registry \
  -v wayfinder-alpine-cargo-git:/usr/local/cargo/git \
  "${env_args[@]}" \
  "$image" \
  "$@"
