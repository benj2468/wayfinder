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
# `archive.nix` wants `nix/default.nix`'s `commonArgs` and `cargoArtifacts`,
# which that file keeps private, so they are taken from the unstamped
# `wayfinder-tap` package built from them: the same `cargoArtifacts`
# derivation, so the workspace's dependencies come from the cache rather than
# compiling again. The identity is this checkout's commit when the tree is
# clean, and none when it is dirty, as the flake's `buildCommit` would give.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
system=${1:-$(nix eval --raw --impure --expr builtins.currentSystem)}
if [ -z "$(git -C "$root" status --porcelain)" ]; then
  commit="\"$(git -C "$root" rev-parse --short=7 HEAD)\""
else
  commit=null
fi

nix build --no-link --print-build-logs --print-out-paths --impure --expr "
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
      inherit (tap) cargoArtifacts;
      buildVersion = ${commit};
      buildCommit = ${commit};
    };
  in
  pkgs.callPackage (flake.outPath + \"/libs/wayfinder-hil/nix/archive-check.nix\") {
    inherit archive src;
    expectCommit = ${commit};
  }
"
