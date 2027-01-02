#!/usr/bin/env bash
# Fails if any tracked Cargo.lock no longer matches its manifests. Two kinds go
# stale unnoticed otherwise: no CI job builds a `libs/*/fuzz` workspace
# (wf-zpmf), and the root workspace's and wayfinder-py's CI commands run
# without `--locked`, so cargo rewrites a stale lockfile on the runner and the
# job passes. `cargo update --workspace --locked` resolves without downloading
# or building anything, and refuses to write the lockfile.
#
# Run from the repository root. To fix a stale one, run the same command
# without `--locked` in that directory.
set -uo pipefail

# Exact name only: `nix/esp-toolchain/library-Cargo.lock` is a vendored std
# lock with no manifest beside it.
mapfile -t locks < <(git ls-files | grep -E '(^|/)Cargo\.lock$')
if [ ${#locks[@]} -eq 0 ]; then
	echo "no tracked Cargo.lock found; run this from the repository root" >&2
	exit 1
fi

# A lockfile does not depend on the toolchain, but rustup honours a
# `rust-toolchain.toml` and fails when it names one that is absent, as the
# Xtensa boards' `esp` is in the CI image. Resolve everything with the default.
if [ -z "${RUSTUP_TOOLCHAIN:-}" ] && command -v rustup >/dev/null; then
	RUSTUP_TOOLCHAIN=$(rustup default | cut -d' ' -f1)
	export RUSTUP_TOOLCHAIN
fi

stale=()
for lock in "${locks[@]}"; do
	dir=$(dirname "$lock")
	if ! (cd "$dir" && cargo update --workspace --locked --quiet); then
		stale+=("$dir")
	fi
done

if [ ${#stale[@]} -ne 0 ]; then
	for dir in "${stale[@]}"; do
		echo "stale lockfile: $dir/Cargo.lock (fix: cd $dir && cargo update --workspace)"
	done
	exit 1
fi
echo "every lockfile is current (${#locks[@]} checked)"
