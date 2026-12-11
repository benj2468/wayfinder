# The HIL rig's tests, prebuilt (design 43 §4.4): one `cargo nextest archive`
# of `wayfinder-hil`, which the rig runs with
#
#     cargo-nextest nextest run --archive-file <out>/wayfinder-hil.tar.zst \
#       --workspace-remap <checkout> --run-ignored all
#
# The Pi never compiles (design 43 goal 3), and it needs no `cargo` to run
# this: nextest takes the workspace metadata from the archive (design 43 §9.1,
# checked by `archive-check.nix` beside this file).
#
# Meant to be called from `nix/default.nix`, with that file's own `commonArgs`
# and `cargoArtifacts`, so the archive shares the workspace's cached
# dependency build:
#
#     wayfinder-hil-archive = import ../libs/wayfinder-hil/nix/archive.nix {
#       inherit pkgs commonArgs cargoArtifacts buildVersion buildCommit;
#     };
#
# Three choices, each load-bearing:
#
#  - **The release profile**, so the test build reuses `cargoArtifacts`, whose
#    dependencies `buildDepsOnly` compiled in release. A `test`-profile archive
#    would compile every dependency again on every commit.
#  - **The identity compiled in**, as `mkWayfinderStatic` does and for the same
#    reason it cannot be a wrapper: the harness compares each board against its
#    own *compiled* `wayfinder_version::VERSION`
#    (`every_board_runs_the_build_in_this_tree`), and a binary inside a tarball
#    cannot be wrapped. Set on this derivation only, never on `cargoArtifacts`,
#    so the dependencies stay cached across commits.
#  - **The run-time references written out.** Nix finds a closure by scanning
#    the output for store paths, and cannot see into a compressed tarball. So
#    the loader and every library directory the test binaries' `RUNPATH`s name
#    are listed in `nix-support/runtime-references`, uncompressed, and
#    substituting the archive on the Pi brings them along. Without it the
#    archive arrives without, say, the `libudev` the serial-port crate links.
{
  pkgs,
  # `nix/default.nix`'s crane arguments: the filtered source and the build
  # inputs every workspace package shares.
  commonArgs,
  # The workspace's dependencies, built once by `buildDepsOnly commonArgs`.
  cargoArtifacts,
  # The build identity to compile in, from flake metadata; `null` for none.
  buildVersion ? null,
  buildCommit ? null,
}:
pkgs.craneLib.mkCargoDerivation (
  commonArgs
  // {
    inherit cargoArtifacts;
    pname = "wayfinder-hil-archive";
    nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [
      pkgs.cargo-nextest
      pkgs.patchelf
      pkgs.zstd
    ];
    doCheck = false;
    doInstallCargoArtifacts = false;
    buildPhaseCargoCommand = ''
      cargo nextest archive --locked --cargo-profile release -p wayfinder-hil \
        --archive-file wayfinder-hil.tar.zst
    '';
    installPhaseCommand = ''
      mkdir -p $out/nix-support
      cp wayfinder-hil.tar.zst $out/

      unpacked=$(mktemp -d)
      tar --zstd -xf wayfinder-hil.tar.zst -C "$unpacked"
      find "$unpacked" -type f | while read -r file; do
        patchelf --print-interpreter "$file" 2>/dev/null || true
        patchelf --print-rpath "$file" 2>/dev/null | tr ':' '\n' || true
      done | { grep '^/nix/store/' || true; } | sort -u > $out/nix-support/runtime-references
      if [ ! -s $out/nix-support/runtime-references ]; then
        echo "found no loader or library path in the archive's binaries" >&2
        exit 1
      fi
    '';
  }
  // pkgs.lib.optionalAttrs (buildVersion != null) {
    WAYFINDER_BUILD_VERSION = buildVersion;
  }
  // pkgs.lib.optionalAttrs (buildCommit != null) {
    WAYFINDER_BUILD_COMMIT = buildCommit;
  }
)
