# The node firmware the HIL rig flashes before its tests (design 43 §4.7 step
# 3, #309), laid out as `WAYFINDER_HIL_FIRMWARE` expects it
# (`libs/wayfinder-hil/src/firmware.rs`):
#
#   <board crate>/<binary>       the ELF
#   <board crate>/<binary>.env   its build inputs (empty: a node image takes none)
#
# Built here, off the rig, because the rig never builds (design 43 goal 3).
#
# Each board crate is its own Cargo workspace with its own lockfile and its own
# `.cargo/config.toml` (target, `flip-link`, `-Tlink.x`), so each image is built
# from inside its crate's directory exactly as `just flash-nrf52840` builds it.
#
# The build identity is compiled in, not wrapped on: a board has no launcher to
# set a variable in. It is the same `WAYFINDER_BUILD_VERSION`/`_COMMIT` the HIL
# archive is compiled with, so `smoke::every_board_runs_the_build_in_this_tree`
# compares the board's answer against the identical string by construction.
{
  pkgs,
  # The repository source, unfiltered; filtered here.
  src,
  buildVersion ? null,
  buildCommit ? null,
}:
let
  # Each board's target, as its `.cargo/config.toml` names it. The WL55's
  # Cortex-M4 has no FPU, so it alone is soft-float (`eabi`, not `eabihf`).
  hardFloat = "thumbv7em-none-eabihf";
  softFloat = "thumbv7em-none-eabi";
  # The devShell's toolchain (`flake.nix`'s `rustToolchain`): the firmware is
  # developed and flashed by hand on nightly, so it is built here on nightly too.
  toolchain = pkgs.fenix.combine [
    (pkgs.fenix.complete.withComponents [
      "cargo"
      "rustc"
    ])
    pkgs.fenix.targets.${hardFloat}.latest.rust-std
    pkgs.fenix.targets.${softFloat}.latest.rust-std
  ];
  craneLib = pkgs.craneLib.overrideToolchain toolchain;

  # Cargo sources, plus each board's `memory.x` (the application links against
  # it, and the bootloader's `build.rs` derives its own script from the DK's)
  # and the management API's protos, which `wayfinder-protos` compiles.
  firmwareSrc = pkgs.lib.cleanSourceWith {
    inherit src;
    filter =
      path: type:
      (craneLib.filterCargoSources path type)
      || (builtins.match ".*/memory\\.x$" path != null)
      || (builtins.match ".*proto$" path != null);
    name = "wayfinder-firmware-src";
  };

  # One binary of the board crate at `crateDir`, built in that crate's own
  # workspace for `target` (where its `.cargo/config.toml` puts it) and
  # installed at `<crate dir name>/<binary>`.
  buildImage =
    target: crateDir: binary:
    let
      board = baseNameOf crateDir;
    in
    craneLib.mkCargoDerivation (
      {
        pname = binary;
        version = "0.1.0";
        src = firmwareSrc;
        # No dependency-only layer: crane's dummy sources are `std` mains, which
        # do not build for a bare-metal target. A board image compiles in about
        # a minute, so caching its dependencies separately buys little.
        cargoArtifacts = null;
        cargoVendorDir = craneLib.vendorCargoDeps {
          cargoLock = src + "/${crateDir}/Cargo.lock";
        };
        # Build from inside the board crate, so its `.cargo/config.toml` (the
        # target, the `flip-link` linker and `-Tlink.x`) applies.
        postUnpack = ''
          cd "$sourceRoot/${crateDir}"
          sourceRoot=.
        '';
        nativeBuildInputs = [
          pkgs.flip-link
          pkgs.protobuf
          # The release profile keeps debuginfo, whose paths would otherwise
          # keep the vendored sources and the toolchain in the closure the rig
          # substitutes.
          craneLib.removeReferencesToVendoredSourcesHook
          craneLib.removeReferencesToRustToolchainHook
        ];
        doCheck = false;
        doInstallCargoArtifacts = false;
        buildPhaseCargoCommand = ''
          cargo build --release --locked --bin ${binary}
        '';
        installPhaseCommand = ''
          install -Dm644 target/${target}/release/${binary} $out/${board}/${binary}
          : > $out/${board}/${binary}.env
        '';
      }
      // pkgs.lib.optionalAttrs (buildVersion != null) {
        WAYFINDER_BUILD_VERSION = buildVersion;
      }
      // pkgs.lib.optionalAttrs (buildCommit != null) {
        WAYFINDER_BUILD_COMMIT = buildCommit;
      }
    );
in
rec {
  # The DK's two images (`wayfinder_hil::flash::node_images`): the
  # `embassy-boot` bootloader and the application behind it (design 31 §3.1).
  firmware-nrf52840-dk = pkgs.symlinkJoin {
    name = "wayfinder-firmware-nrf52840-dk";
    paths = [
      (buildImage hardFloat "bins/wayfinder-nrf52840-boot" "wayfinder-nrf52840-boot")
      (buildImage hardFloat "bins/wayfinder-nrf52840" "wayfinder-nrf52840")
    ];
  };

  # The NUCLEO-WL55JC's one image, the LoRa relay. It serves no management
  # port, so `hil flash` checks its boot through the probe alone
  # (`wayfinder_hil::flash::boot_evidence`) and the build-identity test skips
  # it; the identity is still compiled in, like every other image here.
  firmware-stm32wl55-nucleo = buildImage softFloat "bins/wayfinder-wl55jc" "wayfinder-wl55jc";

  # Every board kind's images in one directory, the set the archive carries
  # and `hil flash --check` holds to every kind the rig can flash.
  firmware-hil = pkgs.symlinkJoin {
    name = "wayfinder-firmware-hil";
    paths = [
      firmware-nrf52840-dk
      firmware-stm32wl55-nucleo
    ];
  };
}
