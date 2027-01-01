#!/usr/bin/env bash
# CI's `build-static`: build the three static musl binaries with Nix, then
# check each links no shared library and runs, naming its build.
set -euo pipefail

for name in tap ctl tui; do
  nix build --print-build-logs --out-link "result-$name" ".#wayfinder-$name-static"
done
for bin in result-tap/bin/wayfinder-tap result-ctl/bin/wayfinder-ctl result-tui/bin/wayfinder-tui; do
  if nix shell --inputs-from . nixpkgs#binutils -c readelf -d "$bin" | grep NEEDED; then
    echo "$bin links shared libraries; it must be static" >&2
    exit 1
  fi
  out=$("$bin" --version)
  echo "$out"
  case "$out" in
    *unknown*)
      echo "$bin reports an unknown build identity" >&2
      exit 1
      ;;
  esac
done
