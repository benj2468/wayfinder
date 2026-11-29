#!/usr/bin/env bash
# Test for prune-caches.sh: it removes the incremental compilation caches under
# the agent worktrees' target/ directories, including the per-board
# workspaces' (bins/<board>/target/<triple>/<profile>/incremental), and
# nothing else: not compiled dependencies, not a source directory that happens
# to be called `incremental`, and not another checkout beside the agents'.
#
#   scripts/agents/test/prune.sh        (needs bash; no network)
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
agents=$(dirname "$here")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base=$tmp/wt-agent

mk() { mkdir -p "$(dirname "$1")" && echo x >"$1"; }
mk "$base-routing/target/debug/incremental/batman-1/s-abc/dep-graph.bin"
mk "$base-routing/target/debug/deps/libbatman.rlib"
mk "$base-routing/target/release/incremental/wayfinder-2/query-cache.bin"
mk "$base-firmware/bins/wayfinder-wl55jc/target/thumbv7em-none-eabi/release/incremental/fw/x.bin"
mk "$base-firmware/bins/wayfinder-wl55jc/target/thumbv7em-none-eabi/release/wayfinder-wl55jc"
mk "$base-security/libs/wayfinder/src/incremental/mod.rs"
mk "$tmp/wayfinder/target/debug/incremental/mine/x.bin"

fails=0
check() { # <description> <path> <present|absent>
  if [[ $3 == absent && ! -e $2 ]] || [[ $3 == present && -e $2 ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: $2 should be $3"
    fails=$((fails + 1))
  fi
}

exits_zero() { # <description> <status>
  if [[ $2 == 0 ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: exit status $2"
    fails=$((fails + 1))
  fi
}

"$agents/prune-caches.sh" "$base" >/dev/null
exits_zero "exits 0" $?

check "a worktree's debug incremental cache is removed" "$base-routing/target/debug/incremental" absent
check "a worktree's release incremental cache is removed" "$base-routing/target/release/incremental" absent
check "a board workspace's incremental cache is removed" \
  "$base-firmware/bins/wayfinder-wl55jc/target/thumbv7em-none-eabi/release/incremental" absent
check "compiled dependencies stay" "$base-routing/target/debug/deps/libbatman.rlib" present
check "built binaries stay" "$base-firmware/bins/wayfinder-wl55jc/target/thumbv7em-none-eabi/release/wayfinder-wl55jc" present
check "a source directory named incremental stays" "$base-security/libs/wayfinder/src/incremental/mod.rs" present
check "a checkout that is not an agent worktree is untouched" "$tmp/wayfinder/target/debug/incremental/mine/x.bin" present

"$agents/prune-caches.sh" "$tmp/nothing-here" >/dev/null
exits_zero "no worktrees is not an error" $?

if ((fails)); then
  echo "$fails prune check(s) failed"
  exit 1
fi
echo "all prune checks passed"
