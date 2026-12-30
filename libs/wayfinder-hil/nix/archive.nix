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
# Meant to be called from `nix/default.nix`, with that file's own
# `commonArgs`:
#
#     wayfinder-hil-archive = import ../libs/wayfinder-hil/nix/archive.nix {
#       inherit pkgs commonArgs buildVersion buildCommit;
#     };
#
# Four choices, each load-bearing:
#
#  - **Its own dependency build**, scoped to `-p wayfinder-hil` with its
#    dev-dependencies, as the `cargo test --no-run` that `nextest archive`
#    runs resolves them. The workspace's `cargoArtifacts` cannot be reused:
#    they were built with every workspace member's features unified, so a
#    `-p wayfinder-hil` build fingerprints the dependencies differently and
#    compiles all of them again. With the scoped build, only workspace crates
#    compile on each commit; `wayfinder-web` does the same for the same reason.
#  - **The release profile with assertions on.** `debug-assertions` and
#    `overflow-checks` are what a `cargo test` of the harness and the client
#    crates it drives would have, so they are kept. Release is kept for the
#    rest: the Pi substitutes this archive on every commit, and the test
#    profile's full debuginfo for the workspace crates would ride along.
#  - **The identity compiled in**, as `mkWayfinderStatic` does and for the same
#    reason it cannot be a wrapper: the harness compares each board against its
#    own *compiled* `wayfinder_version::VERSION`
#    (`every_board_runs_the_build_in_this_tree`), and a binary inside a tarball
#    cannot be wrapped. Set on the archive only, never on its dependency
#    build, so the dependencies stay cached across commits.
#  - **The run-time references written out.** Nix finds a closure by scanning
#    the output for store paths, and cannot see into a compressed tarball. So
#    the loader and every library directory the test binaries' `RUNPATH`s name
#    are listed in `nix-support/runtime-references`, uncompressed, and
#    substituting the archive on the Pi brings them along. Without it the
#    archive arrives without the glibc loader its binaries name as their
#    interpreter. `check.sh` checks that Nix registered each of them.
#
# `bin/hil-report` and `bin/hil` ride in the same output (design 43 §4.7):
# the rig turns its JUnit into a verdict with the first and puts the run's
# firmware on its boards with the second's `hil flash`. The job runs this
# `bin/hil` by its archive path, not the rig's own `hil` on `PATH`, so the
# flash step is always the run's commit, and substitutes both with the
# archive rather than building them. `cargo nextest archive` already compiled
# them, as binary targets of the archived package.
{
  pkgs,
  # `nix/default.nix`'s crane arguments: the filtered source and the build
  # inputs every workspace package shares.
  commonArgs,
  # `commonArgs.src` without the crates outside the root workspace, for the
  # dependency build alone (`nix/default.nix`'s `depsSrc`).
  depsSrc ? commonArgs.src,
  # The build identity to compile in, from flake metadata; `null` for none.
  buildVersion ? null,
  buildCommit ? null,
  # The node firmware `hil flash` writes (`nix/firmware.nix`), in the layout
  # `WAYFINDER_HIL_FIRMWARE` names. Linked in as `$out/firmware`, so it is in
  # the closure `nix copy` sends and every job flashes the images built with
  # the same identity as its tests.
  firmware,
}:
let
  profileArgs = {
    CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS = "true";
    CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS = "true";
  };
  # The same `cargo test --no-run` resolution `nextest archive` makes, over
  # crane's dummy sources: every dependency, none of the workspace crates.
  cargoArtifacts = pkgs.craneLib.buildDepsOnly (
    commonArgs
    // profileArgs
    // {
      src = depsSrc;
      pname = "wayfinder-hil"; # crane names it `wayfinder-hil-deps`
      doCheck = false;
      buildPhaseCargoCommand = ''
        cargo test --no-run --locked --release -p wayfinder-hil
      '';
    }
  );
in
pkgs.craneLib.mkCargoDerivation (
  commonArgs
  // profileArgs
  // {
    inherit cargoArtifacts;
    pname = "wayfinder-hil-archive";
    nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [
      pkgs.cargo-nextest
      pkgs.patchelf
      pkgs.zstd
      # `buildPackage` has these and `mkCargoDerivation` does not. Without
      # them `bin/hil-report`'s panic locations keep the vendored crate
      # sources (650 MiB) in the closure the Pi substitutes.
      pkgs.craneLib.removeReferencesToVendoredSourcesHook
      pkgs.craneLib.removeReferencesToRustToolchainHook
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
      install -Dm755 target/release/hil-report $out/bin/hil-report
      install -Dm755 target/release/hil $out/bin/hil
      ln -s ${firmware} $out/firmware

      # What `--workspace-remap` needs and nothing else (design 43 §9.1): each
      # test runs in its crate's directory, nextest reads its profiles and the
      # `hil` test group from `.config/nextest.toml`, and it refuses a root
      # with no workspace manifest. With this the rig needs no checkout.
      install -Dm644 .config/nextest.toml $out/workspace/.config/nextest.toml
      install -Dm644 Cargo.toml $out/workspace/Cargo.toml
      install -Dm644 libs/wayfinder-hil/Cargo.toml $out/workspace/libs/wayfinder-hil/Cargo.toml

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
