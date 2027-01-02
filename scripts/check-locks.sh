#!/usr/bin/env bash
# Fails if any `libs/*/fuzz` workspace's Cargo.lock no longer matches its
# manifests. No CI job builds a fuzz workspace, so without this a PR that
# changes a fuzzed crate's dependencies leaves that lockfile stale unnoticed
# (wf-zpmf). `cargo update --workspace --locked` resolves without downloading
# or building anything, and refuses to write the lockfile.
#
# Run from the repository root. To fix a stale one, run the same command
# without `--locked` in that directory.
set -uo pipefail

shopt -s nullglob
dirs=(libs/*/fuzz)
if [ ${#dirs[@]} -eq 0 ]; then
	echo "no libs/*/fuzz workspace found; run this from the repository root" >&2
	exit 1
fi

stale=()
for dir in "${dirs[@]}"; do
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
echo "every fuzz lockfile is current (${#dirs[@]} checked)"
