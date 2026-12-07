#!/usr/bin/env bash
# Remove the incremental compilation caches from the agent worktrees.
#
# Each agent keeps one persistent worktree so its target/ survives between
# runs, and the incremental caches under it are what grows: 17 GB across three
# worktrees in two days on the agents' host, until every run died at the free-disk check.
# They only speed up rebuilding the workspace's own crates; compiled
# dependencies (target/*/deps) and binaries stay, so the cost of clearing them
# is one slower build per agent. Board workspaces keep their own target/
# (bins/<board>/target/<triple>/<profile>/incremental), so those go too.
#
# Only <WT_BASE>-* is touched, never another checkout. run-loop.sh calls this
# under its lock, so no agent session is building while it runs.
#
#   prune-caches.sh <WT_BASE>     prints each directory it removes
set -euo pipefail
base=${1:?usage: prune-caches.sh <WT_BASE>}

shopt -s nullglob
worktrees=("$base"-*/)
((${#worktrees[@]})) || exit 0

# -prune: never descend into a cache being deleted; the depth covers
# bins/<board>/target/<triple>/<profile>/incremental.
find "${worktrees[@]}" -maxdepth 7 -type d -name incremental -path '*/target/*' -prune -print |
  while IFS= read -r dir; do
    rm -rf -- "$dir"
    printf '%s\n' "$dir"
  done
