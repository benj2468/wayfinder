#!/usr/bin/env bash
# Builds `archive.nix` and runs `archive-check.nix` against it, without going
# through the flake: the flake wiring (`nix/default.nix`'s call to
# `archive.nix`, and `flake.nix`'s package and check entries) is Ben's to add,
# and this is how the HIL lane checks the derivation until it is wired, and
# afterwards without a full `nix flake check`. Run from inside the repository:
#
#     libs/wayfinder-hil/nix/check.sh [system]
#
# `system` defaults to the host's. The rig's is `aarch64-linux`.
#
# `archive.nix` wants `nix/default.nix`'s `commonArgs`, which that file keeps
# private, so they are restated here from the unstamped `wayfinder-tap`
# package's. The identity is this checkout's commit when the tree is clean,
# and none when it is dirty, as the flake's `buildCommit` would give.
#
# After the run, it checks the archive's closure, which the sandboxed run
# cannot (see `archive-check.nix`): every loader and `RUNPATH` directory the
# archive's binaries name must be in a store path Nix registered as one of the
# archive's references, or the Pi substitutes the archive without it.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
system=${1:-$(nix eval --raw --impure --expr builtins.currentSystem)}
if [ -z "$(git -C "$root" status --porcelain)" ]; then
  commit="\"$(git -C "$root" rev-parse --short=7 HEAD)\""
else
  commit=null
fi

expr="
  let
    flake = builtins.getFlake \"git+file://${root}\";
    pkgs = import flake.inputs.nixpkgs {
      system = \"${system}\";
      overlays = [
        flake.inputs.fenix.overlays.default
        (final: prev: { craneLib = flake.inputs.crane.mkLib prev; })
      ];
    };
    src = pkgs.lib.cleanSource flake.outPath;
    tap = (pkgs.callPackage (flake.outPath + \"/nix\") { inherit src; }).wayfinder-tap;
    archive = import (flake.outPath + \"/libs/wayfinder-hil/nix/archive.nix\") {
      inherit pkgs;
      commonArgs = {
        inherit (tap) src version;
        nativeBuildInputs = [ pkgs.protobuf pkgs.pkg-config ];
        buildInputs = [ pkgs.dbus ];
      };
      buildVersion = ${commit};
      buildCommit = ${commit};
    };
  in
  {
    inherit archive;
    tools = pkgs.symlinkJoin { name = \"hil-archive-check-tools\"; paths = [ pkgs.patchelf pkgs.zstd ]; };
    check = pkgs.callPackage (flake.outPath + \"/libs/wayfinder-hil/nix/archive-check.nix\") {
      inherit archive src;
      expectCommit = ${commit};
    };
  }
"

nix build --no-link --print-build-logs --impure --expr "(${expr}).check"
archive=$(nix build --no-link --print-out-paths --impure --expr "(${expr}).archive")
tools=$(nix build --no-link --print-out-paths --impure --expr "(${expr}).tools")
export PATH="$tools/bin:$PATH"

# Each path a binary in the archive names, reduced to its store path, must be
# a registered reference of the archive's output.
unpacked=$(mktemp -d)
trap 'rm -rf "$unpacked"' EXIT
tar --zstd -xf "$archive/wayfinder-hil.tar.zst" -C "$unpacked"
references=$(nix-store --query --references "$archive")
missing=0
while read -r store_path; do
  case "$store_path" in
  "$archive") ;; # a runpath into the archive's own output
  *)
    if ! grep -qxF "$store_path" <<<"$references"; then
      echo "the archive's binaries load from $store_path, which is not one of its references" >&2
      missing=1
    fi
    ;;
  esac
done < <(
  find "$unpacked" -type f | while read -r file; do
    patchelf --print-interpreter "$file" 2>/dev/null || true
    patchelf --print-rpath "$file" 2>/dev/null | tr ':' '\n' || true
  done | { grep -o '^/nix/store/[^/]*' || true; } | sort -u
)
if [ "$missing" -ne 0 ]; then
  exit 1
fi
echo "every loader and runpath in the archive is in its closure"
