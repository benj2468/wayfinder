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
# The Espressif Xtensa boards (the original ESP32, the S3) are built the same
# way on a different compiler: Espressif's rustc fork and GCC, packaged by
# `./esp-toolchain` from the same release `espup` installs for the devShell.
# Their directories also carry the board's `partitions.csv` beside the ELF: an
# ESP image is flashed together with its partition table (`espflash
# --partition-table`), and the durable store lives in a partition it declares.
#
# The ESP32-C6 is the exception among the ESPs: RISC-V on an upstream target,
# so it builds on the same fenix toolchain as the Cortex-M boards and links
# with `rust-lld`, but carries its `partitions.csv` like the Xtensa ones.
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
  # The ESP32-C6 (RV32IMAC). Kept in step with `espRiscvTarget` in flake.nix.
  espRiscv = "riscv32imac-unknown-none-elf";
  # The compiler CI's stack and footprint gates measure with, so that what they
  # pass is what these images are. See `./rust-manifest.nix`.
  rustManifest = import ./rust-manifest.nix;
  toolchain = pkgs.fenix.combine [
    ((pkgs.fenix.fromManifestFile rustManifest).withComponents [
      "cargo"
      "rustc"
    ])
    (pkgs.fenix.targets.${hardFloat}.fromManifestFile rustManifest).rust-std
    (pkgs.fenix.targets.${softFloat}.fromManifestFile rustManifest).rust-std
    (pkgs.fenix.targets.${espRiscv}.fromManifestFile rustManifest).rust-std
  ];
  craneLib = pkgs.craneLib.overrideToolchain toolchain;

  # The Xtensa boards' compiler and linker. See `./esp-toolchain`.
  espToolchain = import ./esp-toolchain { inherit pkgs; };
  craneLibEsp = pkgs.craneLib.overrideToolchain espToolchain.rust;

  # Cargo sources, plus each board's `memory.x` (the application links against
  # it, and the bootloader's `build.rs` derives its own script from the DK's),
  # each ESP board's `partitions.csv` (installed beside its image), and the
  # management API's protos, which `wayfinder-protos` compiles.
  firmwareSrc = pkgs.lib.cleanSourceWith {
    inherit src;
    filter =
      path: type:
      (craneLib.filterCargoSources path type)
      || (builtins.match ".*/memory\\.x$" path != null)
      || (builtins.match ".*/partitions\\.csv$" path != null)
      || (builtins.match ".*proto$" path != null);
    name = "wayfinder-firmware-src";
  };

  # How each compiler family builds a board crate at `crateDir`: the crane
  # instance, the vendored dependencies, the tools on PATH and what is
  # installed beside the ELF.
  cortexM = crateDir: {
    inherit craneLib;
    cargoVendorDir = craneLib.vendorCargoDeps {
      cargoLock = src + "/${crateDir}/Cargo.lock";
    };
    tools = [ pkgs.flip-link ];
    installExtra = _board: "";
  };
  # The RISC-V ESP: the Cortex-M boards' compiler (a prebuilt `core`, no
  # `build-std`) linked by `rust-lld` and, unlike those boards, without
  # `flip-link`, so no tools; with the ESP partition table beside the image.
  espRiscvFamily = crateDir: {
    inherit craneLib;
    cargoVendorDir = craneLib.vendorCargoDeps {
      cargoLock = src + "/${crateDir}/Cargo.lock";
    };
    tools = [ ];
    installExtra = board: ''
      install -Dm644 partitions.csv $out/${board}/partitions.csv
    '';
  };
  xtensa = crateDir: {
    craneLib = craneLibEsp;
    # The board's own dependencies *and* the standard library's: the fork
    # ships no prebuilt `core` for these targets, so `-Zbuild-std` compiles
    # the sysroot from `rust-src`, resolving its dependencies against
    # `library/Cargo.lock` — which has to be vendored like any other, or the
    # offline build fails on the first of them.
    cargoVendorDir = craneLibEsp.vendorMultipleCargoDeps {
      cargoLockList = [
        (src + "/${crateDir}/Cargo.lock")
        espToolchain.libraryCargoLock
      ];
    };
    # `xtensa-esp32*-elf-gcc`, the linker the fork's target specs name.
    tools = [ espToolchain.gcc ];
    installExtra = board: ''
      install -Dm644 partitions.csv $out/${board}/partitions.csv
    '';
  };

  # One binary of the board crate at `crateDir`, built in that crate's own
  # workspace for `target` (where its `.cargo/config.toml` puts it) by the
  # compiler `family` (`cortexM`, `espRiscvFamily` or `xtensa`, above), and installed at
  # `<crate dir name>/<binary>`.
  buildImage =
    family: target: crateDir: binary:
    let
      board = baseNameOf crateDir;
      f = family crateDir;
      # `bins/<board>` back up to the source root: one `..` per component.
      crateRoot = pkgs.lib.concatMapStringsSep "/" (_: "..") (pkgs.lib.splitString "/" crateDir);
      triple = pkgs.lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] target);
      rustflagsVar = "CARGO_TARGET_${triple}_RUSTFLAGS";
    in
    f.craneLib.mkCargoDerivation (
      {
        pname = binary;
        version = "0.1.0";
        src = firmwareSrc;
        # No dependency-only layer: crane's dummy sources are `std` mains, which
        # do not build for a bare-metal target. A board image compiles in about
        # a minute, so caching its dependencies separately buys little.
        cargoArtifacts = null;
        inherit (f) cargoVendorDir;
        # Build from inside the board crate, so its `.cargo/config.toml` (the
        # target, the linker and its scripts, `build-std`) applies.
        postUnpack = ''
          cd "$sourceRoot/${crateDir}"
          sourceRoot=.
        '';
        nativeBuildInputs = f.tools ++ [
          pkgs.protobuf
          # The release profile keeps debuginfo, whose paths would otherwise
          # keep the vendored sources and the toolchain in the closure the rig
          # substitutes.
          f.craneLib.removeReferencesToVendoredSourcesHook
          f.craneLib.removeReferencesToRustToolchainHook
        ];
        doCheck = false;
        doInstallCargoArtifacts = false;
        buildPhaseCargoCommand = ''
          # Strip the sandbox's source path, as every other image build does
          # (`_remap` in the `justfile`).
          root=$(realpath ${crateRoot})
          export ${rustflagsVar}="--remap-path-prefix=$root=."
          cargo build --release --locked --bin ${binary}
        '';
        installPhaseCommand = ''
          install -Dm644 target/${target}/release/${binary} $out/${board}/${binary}
          : > $out/${board}/${binary}.env
          ${f.installExtra board}
        '';
      }
      // pkgs.lib.optionalAttrs (buildVersion != null) {
        WAYFINDER_BUILD_VERSION = buildVersion;
      }
      // pkgs.lib.optionalAttrs (buildCommit != null) {
        WAYFINDER_BUILD_COMMIT = buildCommit;
      }
    );

  # CI's checks on an Xtensa board (`build-xtensa` in ci.yml): the lint, then
  # the stack gate on the `--release` image, as the
  # justfile's `clippy-<board>` and `stack-budget-<board>` run them. Both in one
  # derivation, and the lint in `--release` too, so the build scripts and proc
  # macros are compiled once. It carries no build identity, which would make
  # every commit a rebuild.
  #
  # The image is built with a dummy firmware key: without one a board that
  # takes updates compiles the update path out (`FIRMWARE_KEY` in the ESP32's
  # `main.rs`), and the gate would pass an image nobody updates.
  xtensaCheck =
    target: chip:
    let
      crateDir = "bins/wayfinder-${chip}";
      f = xtensa crateDir;
    in
    f.craneLib.mkCargoDerivation {
      pname = "wayfinder-${chip}-check";
      version = "0.1.0";
      src = firmwareSrc;
      cargoArtifacts = null;
      inherit (f) cargoVendorDir;
      postUnpack = ''
        cd "$sourceRoot/${crateDir}"
        sourceRoot=.
      '';
      nativeBuildInputs = f.tools ++ [
        pkgs.protobuf
        pkgs.python3
      ];
      doCheck = false;
      doInstallCargoArtifacts = false;
      WAYFINDER_FIRMWARE_KEY = pkgs.lib.concatStrings (pkgs.lib.replicate 32 "ab");
      buildPhaseCargoCommand = ''
        cargo clippy --release --locked --all-targets -- -D warnings
        cargo build --release --locked
        python3 ${../scripts/stack-budget.py} \
          target/${target}/release/wayfinder-${chip} --chip ${chip} | tee stack-budget.txt
      '';
      installPhaseCommand = "install -Dm644 stack-budget.txt $out/stack-budget.txt";
    };
in
rec {
  # The DK's two images (`wayfinder_hil::flash::node_images`): the
  # `embassy-boot` bootloader and the application behind it (design 31 §3.1).
  firmware-nrf52840-dk = pkgs.symlinkJoin {
    name = "wayfinder-firmware-nrf52840-dk";
    paths = [
      (buildImage cortexM hardFloat "bins/wayfinder-nrf52840-boot" "wayfinder-nrf52840-boot")
      (buildImage cortexM hardFloat "bins/wayfinder-nrf52840" "wayfinder-nrf52840")
    ];
  };

  # The NUCLEO-WL55JC's one image, the LoRa relay. It serves no management
  # port, so `hil flash` checks its boot through the probe alone
  # (`wayfinder_hil::flash::boot_evidence`) and the build-identity test skips
  # it; the identity is still compiled in, like every other image here.
  firmware-stm32wl55-nucleo = buildImage cortexM softFloat "bins/wayfinder-wl55jc" "wayfinder-wl55jc";

  # The Espressif Xtensa boards, on the fork (`./esp-toolchain`). Each serves
  # its management API over serial: UART0 behind a USB bridge on the ESP32,
  # the on-die USB-Serial-JTAG on the S3.
  #
  # Carried in the archive ahead of the harness being able to flash them
  # (wf-360): `hil flash` has no ESP board kind and no `espflash` write path
  # yet, so for now these are images the rig *holds*, built from the run's own
  # commit, rather than images it writes.
  firmware-esp32 = buildImage xtensa "xtensa-esp32-none-elf" "bins/wayfinder-esp32" "wayfinder-esp32";
  firmware-esp32s3 =
    buildImage xtensa "xtensa-esp32s3-none-elf" "bins/wayfinder-esp32s3"
      "wayfinder-esp32s3";

  firmware-check-esp32 = xtensaCheck "xtensa-esp32-none-elf" "esp32";
  firmware-check-esp32s3 = xtensaCheck "xtensa-esp32s3-none-elf" "esp32s3";

  # The ESP32-C6, RISC-V on the fenix toolchain rather than the fork: the same
  # node as the S3, its management API on the on-die USB-Serial-JTAG. Carried
  # ahead of an ESP board kind for the same reason as the two above (wf-360).
  firmware-esp32c6 = buildImage espRiscvFamily espRiscv "bins/wayfinder-esp32c6" "wayfinder-esp32c6";

  # Every board kind's images in one directory, the set the archive carries
  # and `hil flash --check` holds to every kind the rig can flash.
  firmware-hil = pkgs.symlinkJoin {
    name = "wayfinder-firmware-hil";
    paths = [
      firmware-nrf52840-dk
      firmware-stm32wl55-nucleo
      firmware-esp32
      firmware-esp32s3
      firmware-esp32c6
    ];
  };
}
