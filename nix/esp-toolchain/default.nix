# Espressif's Xtensa Rust toolchain as Nix derivations: the same release
# `espup` installs into `$HOME` for the devShell (`just esp-toolchain`), fetched
# by hash and patched to run from the store, so a firmware image for an Xtensa
# part (the original ESP32, the S3) can be built like any other board's.
#
# Why this exists at all: Xtensa has no *usable* upstream LLVM backend yet. As
# of rustc 1.99 / LLVM 23 a stock nightly lists `xtensa-esp32s3-none-elf` and
# carries a partial backend, but it knows no `esp32s3` CPU and cannot lower a
# float constant, so it fails inside `compiler_builtins`. The compiler is the
# esp-rs fork, published as prebuilt tarballs — which is the input here.
#
# Two derivations matching what `espup` lays down, plus one checked-in file:
#
# - `rust`: the fork's `rustc` + `cargo` + `clippy` + the host's `rust-std`
#   (for build scripts and proc macros), plus `rust-src`, which `-Zbuild-std` compiles the
#   Xtensa sysroot from — the fork ships no prebuilt `core` for these targets.
# - `gcc`: `xtensa-esp-elf`, the GCC/binutils the fork's target specs name as
#   their linker (`xtensa-esp32s3-elf-gcc` and friends).
# - `libraryCargoLock`: `rust-src`'s `library/Cargo.lock`, the dependency set
#   `-Zbuild-std` resolves. It is a *checked-in copy* (`library-Cargo.lock`)
#   rather than read out of `rust` because crane vendors from a lockfile at
#   evaluation time, and reading one out of a derivation's output would make
#   every evaluation of the flake build the toolchain first
#   (import-from-derivation). `rust`'s install phase compares the two, so a
#   version bump that forgets the copy fails here, at the toolchain, rather
#   than as an unvendored crate halfway through a firmware build.
#
# **Bumping**: change `version`/`gccVersion`, take each asset's `sha256` from
# GitHub's release metadata (`gh api repos/esp-rs/rust-build/releases/tags/v<version>
# --jq '.assets[] | [.name, .digest]'`, and likewise for
# `espressif/crosstool-NG`), and refresh `library-Cargo.lock` from the new
# `rust-src`. Bump the justfile's `esp_toolchain_version` with it — that is
# what `just esp-toolchain` installs for the devShell — or a board built by
# hand and the same board built here are compiled by different compilers.
#
# Linux only (aarch64 and x86_64): those are the hosts that build the HIL
# archive, and the only ones the tarballs below are pinned for.
{ pkgs }:
let
  inherit (pkgs) lib stdenv;

  version = "1.97.0.0";
  gccVersion = "15.2.0_20250920";

  hosts = {
    aarch64-linux = {
      rustTriple = "aarch64-unknown-linux-gnu";
      rustHash = "sha256:dc6efa8906849608497c2ffb3d6a9466588835a79b5e8886c229de133640945c";
      gccTriple = "aarch64-linux-gnu";
      gccHash = "sha256:66ae567726b9d7ab234b16dfebbe5a7ba8891463bfb3e28cc4a45c509c9b0b7b";
    };
    x86_64-linux = {
      rustTriple = "x86_64-unknown-linux-gnu";
      rustHash = "sha256:a99bfee69221e9ff6d86388f6811ee688cd405e6a0400a3cd1784e8d463e9d99";
      gccTriple = "x86_64-linux-gnu";
      gccHash = "sha256:e3d77ad14544814527bbe7a2d0f79ec4592a4e23392c51c7388c0e686b6a6977";
    };
  };
  system = stdenv.hostPlatform.system;
  host =
    hosts.${system}
      or (throw "esp-toolchain: no Xtensa toolchain pinned for ${system}; see nix/esp-toolchain");

  rustRelease = "https://github.com/esp-rs/rust-build/releases/download/v${version}";

  rustTarball = pkgs.fetchurl {
    url = "${rustRelease}/rust-${version}-${host.rustTriple}.tar.xz";
    hash = host.rustHash;
  };
  rustSrcTarball = pkgs.fetchurl {
    url = "${rustRelease}/rust-src-${version}.tar.xz";
    hash = "sha256:568d688b9f8f332ec4d04657544fad23e99ce11e9e6cf5835979e68a28c68b73";
  };
  gccTarball = pkgs.fetchurl {
    url = "https://github.com/espressif/crosstool-NG/releases/download/esp-${gccVersion}/xtensa-esp-elf-${gccVersion}-${host.gccTriple}.tar.xz";
    hash = host.gccHash;
  };

  libraryCargoLock = ./library-Cargo.lock;
in
{
  inherit libraryCargoLock;

  rust = stdenv.mkDerivation {
    pname = "esp-rust";
    inherit version;
    # Unpacked by hand in `installPhase`: the toolchain tarball also carries
    # docs, rustfmt and rust-analyzer, ~1 GB unpacked that nothing here
    # installs, so only the installer and the four components are extracted.
    dontUnpack = true;

    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    # What the fork's `librustc_driver`, `cargo` and `rust-lld` link against
    # beyond glibc — the same set the devShell hands `nix-ld`.
    buildInputs = [
      stdenv.cc.cc.lib
      pkgs.zlib
    ];

    dontConfigure = true;
    dontBuild = true;
    # Stripping would rewrite `librustc_driver`, whose hash-suffixed name
    # `rustc` resolves through its RPATH; the binaries ship stripped already.
    dontStrip = true;

    installPhase = ''
      runHook preInstall

      # rust-installer bundles, whose top directories are
      # `rust-nightly-<host>` and `rust-src-nightly` whatever the release is
      # called. Only the components a build and CI's lint need: no docs or
      # rustfmt. `components` is rewritten to name just those, since the
      # installer installs everything it lists.
      bundle=rust-nightly-${host.rustTriple}
      tar -xf ${rustTarball} \
        "$bundle/install.sh" "$bundle/rust-installer-version" \
        "$bundle/rustc" "$bundle/cargo" "$bundle/clippy-preview" \
        "$bundle/rust-std-${host.rustTriple}"
      printf '%s\n' rustc cargo clippy-preview rust-std-${host.rustTriple} > "$bundle/components"
      tar -xf ${rustSrcTarball}

      patchShebangs "$bundle/install.sh" rust-src-nightly/install.sh
      "$bundle/install.sh" --prefix="$out" --disable-ldconfig
      rust-src-nightly/install.sh --prefix="$out" --disable-ldconfig

      # The installer's own bookkeeping names the build directory.
      rm -f "$out"/lib/rustlib/{install.log,uninstall.sh,manifest-*}

      # The checked-in lockfile must be the one this `rust-src` resolves
      # against — see the header.
      if ! cmp -s ${libraryCargoLock} "$out/lib/rustlib/src/rust/library/Cargo.lock"; then
        echo "nix/esp-toolchain/library-Cargo.lock does not match rust-src ${version}'s" >&2
        echo "library/Cargo.lock; copy it from $out/lib/rustlib/src/rust/library/" >&2
        exit 1
      fi

      runHook postInstall
    '';

    meta = {
      description = "Espressif's Rust fork for the Xtensa ESP32 parts (prebuilt)";
      homepage = "https://github.com/esp-rs/rust-build";
      platforms = lib.attrNames hosts;
      sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
    };
  };

  gcc = stdenv.mkDerivation {
    pname = "xtensa-esp-elf";
    version = gccVersion;
    src = gccTarball;

    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [ stdenv.cc.cc.lib ];

    dontConfigure = true;
    dontBuild = true;
    dontStrip = true;

    installPhase = ''
      runHook preInstall
      cp -r . "$out"
      runHook postInstall
    '';

    meta = {
      description = "Espressif's GCC and binutils for the Xtensa ESP32 parts (prebuilt)";
      homepage = "https://github.com/espressif/crosstool-NG";
      platforms = lib.attrNames hosts;
      sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
    };
  };
}
