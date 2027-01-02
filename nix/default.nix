{
  pkgs,
  # The whole repository, from `lib.cleanSource`. Narrowed below, before
  # anything is built from it.
  src,
  # The build identity to stamp on each binary, from flake metadata. Optional
  # so a plain `callPackage ./nix {}` still works: `null` stamps nothing, and
  # the binaries report what `wayfinder-version`'s build script found (with no
  # `.git` in the store source, "unknown").
  buildVersion ? null,
  # The full commit, alongside the above — see `flake.nix` for why both.
  buildCommit ? null,
  ...
}@inputs:
with pkgs.craneLib;
let
  # The top-level entries the crates and board images are built from. The
  # filters below pick files by extension, so without this a commit to
  # `.gitleaks.toml` or `www/index.html` recompiles every package. `assets` is
  # `wayfinder-web`'s logo, and `.config` is nextest's, for the HIL archive.
  crateRoots = [
    "Cargo.lock"
    "Cargo.toml"
    ".config"
    "assets"
    "bins"
    "libs"
  ];
  src = pkgs.lib.cleanSourceWith {
    inherit (inputs) src;
    filter =
      path: _type:
      let
        relative = pkgs.lib.removePrefix "${toString inputs.src.origSrc}/" path;
      in
      builtins.elem (builtins.head (pkgs.lib.splitString "/" relative)) crateRoots;
  };

  # The pinned stable release, for the packages below that need more than
  # nixpkgs' rustc has (a wasm32 or musl `rust-std`). See `./rust-manifest.nix`.
  rustManifest = import ./rust-manifest.nix;
  rust = pkgs.fenix.fromManifestFile rustManifest;

  protoFilter = path: type: builtins.match ".*proto$" path != null;
  # `bins/wayfinder-web`'s stylesheet is a build input to `cargo leptos`, and
  # `filterCargoSources` keeps only Rust/Cargo files — without this the web
  # package builds against a missing stylesheet.
  webAssetFilter = path: type: builtins.match ".*\\.(css|html|ico|svg|png|woff2)$" path != null;
  # `wayfinder-hil`'s report tests `include_str!` their JUnit fixtures, so the
  # HIL archive does not compile without them.
  fixtureFilter = path: type: builtins.match ".*/libs/wayfinder-hil/fixtures/.*" path != null;
  # `wayfinder-hil`'s `deploy.rs` `include_str!`s the host's deploy gate
  # (design 49), whose tests run it, so the archive does not compile without it.
  dutGateFilter =
    path: type: builtins.match ".*/nix/machines/hil-rig/dut/hil-deploy-gate" path != null;
  commonArgs = {
    src = pkgs.lib.cleanSourceWith {
      inherit src;
      filter =
        path: type:
        (filterCargoSources path type)
        || (protoFilter path type)
        || (webAssetFilter path type)
        || (fixtureFilter path type)
        || (dutGateFilter path type);
      name = "wayfinder-src"; # Be reproducible, regardless of the directory name
    };
    # This is just the name for the workspace pre-build. It will be overwritten by each package;
    pname = "wayfinder-workspace";
    version = "0.1.0";
    nativeBuildInputs = with pkgs; [
      protobuf
      pkg-config
    ];
    buildInputs = with pkgs; [
      dbus
    ];
  };

  # The source of the host packages' dependency builds: `commonArgs.src`
  # without the crates outside the root workspace (the boards, the fuzz
  # targets, `wayfinder-py`). Crane keeps every manifest it finds there, so
  # editing one of theirs would recompile every third-party crate (wf-ldt9).
  # The packages themselves keep them: `wayfinder-hil`'s tests read the boards'.
  rootMembers =
    (builtins.fromTOML (builtins.readFile "${inputs.src.origSrc}/Cargo.toml")).workspace.members;
  depsSrc = pkgs.lib.cleanSourceWith {
    inherit (commonArgs) src;
    filter =
      path: type:
      type != "directory"
      || !(builtins.pathExists "${path}/Cargo.toml")
      || builtins.elem (pkgs.lib.removePrefix "${toString inputs.src.origSrc}/" path) rootMembers;
    name = "wayfinder-deps-src";
  };
  depsArgs = commonArgs // {
    src = depsSrc;
  };

  cargoArtifacts = buildDepsOnly depsArgs;

  # The build identity goes on at runtime, never into a compile. A
  # revision-dependent variable on any cargo derivation changes its hash on
  # every commit, so CI's binary cache never has the package and every
  # deployment recompiles the workspace crates. Instead each binary is compiled
  # with no identity — the same derivation on every commit that leaves the
  # filtered source alone — and `stamp` wraps it to start with the variables
  # set, which `wayfinder_version::build()` reads (the binaries enable its `std`
  # feature for this). Wrapping is a few symlinks and a tiny launcher, so a new
  # commit costs seconds rather than a recompile.
  buildVersionFlags = pkgs.lib.escapeShellArgs (
    pkgs.lib.optionals (buildVersion != null) [
      "--set"
      "WAYFINDER_BUILD_VERSION"
      buildVersion
    ]
    ++ pkgs.lib.optionals (buildCommit != null) [
      "--set"
      "WAYFINDER_BUILD_COMMIT"
      buildCommit
    ]
  );

  # With no identity this is the compiled package itself, so the unstamped set
  # the NixOS tests use (`flake.nix`) is exactly the derivation a stamped
  # package wraps, and CI's build of it is what a deployment substitutes.
  stamp =
    pkg:
    if buildVersion == null && buildCommit == null then
      pkg
    else
      pkgs.symlinkJoin {
        inherit (pkg) name meta;
        paths = [ pkg ];
        nativeBuildInputs = [ pkgs.makeBinaryWrapper ];
        passthru.unwrapped = pkg;
        postBuild = ''
          for bin in $out/bin/*; do
            wrapProgram "$bin" ${buildVersionFlags}
          done
        '';
      };

  mkWayfinderPkg =
    pname:
    stamp (
      buildPackage (
        commonArgs
        // {
          inherit cargoArtifacts pname;
          cargoExtraArgs = "-p ${pname}";
          doCheck = false;
        }
      )
    );

  wayfinder-tap = mkWayfinderPkg "wayfinder-tap";
  wayfinder-tui = mkWayfinderPkg "wayfinder-tui";
  wayfinder-ctl = mkWayfinderPkg "wayfinder-ctl";
  # The HIL harness's operator binaries (`hil discover`, `hil-devices`,
  # `hil-report`), for the rig (`nix/machines/hil-rig`), which substitutes them
  # and never builds.
  wayfinder-hil = mkWayfinderPkg "wayfinder-hil";

  # Fully static musl binaries for this system's architecture: one file to copy
  # onto a host whose libc is not glibc (an Alpine router board) or onto any
  # Linux of the same arch. CI builds them for x86_64 and aarch64
  # (`build-static`) and fails if any picks up a `NEEDED` entry.
  #
  # Not `pkgsStatic.wayfinder-tap` / `pkgsCross.musl64.wayfinder-tap`, though
  # that is the obvious spelling: nixpkgs' `rustc` for those package sets is
  # not in cache.nixos.org, so it would compile rustc before compiling us. Their
  # C toolchains *are* cached, and fenix serves a prebuilt musl `rust-std`, so
  # this pairs the two: rustc from fenix, linker and C compiler (for `ring`, the
  # bundled sqlite and the vendored libdbus) from `pkgsStatic`.
  #
  # libdbus is compiled from source on musl (libs/blue/Cargo.toml), so there is
  # no `dbus` build input here, and nothing for the binary to need at runtime.
  #
  # Stamped by compiling the identity in, not by `stamp`: that wraps a binary
  # in a launcher built for the build host, which would make the result neither
  # static nor the right arch, and the point of these is ONE file copied to a
  # host with no Nix store. So `WAYFINDER_BUILD_VERSION`/`_COMMIT` go into the
  # environment of the workspace crates' compile, where `wayfinder-version`'s
  # build script reads them (the same mechanism as containers/Dockerfile's
  # `builder-static`). They are set on the final `buildPackage` only, never on
  # `args`, so `cargoArtifacts` (`buildDepsOnly`) is identical on every commit:
  # the third-party dependencies stay cached and only the workspace crates
  # recompile per commit.
  mkWayfinderStatic =
    pname:
    let
      static = pkgs.pkgsStatic;
      target = static.stdenv.hostPlatform.rust.rustcTarget;
      targetEnv = builtins.replaceStrings [ "-" ] [ "_" ] target;
      cc = static.stdenv.cc;
      toolchain = pkgs.fenix.combine [
        rust.cargo
        rust.rustc
        (pkgs.fenix.targets.${target}.fromManifestFile rustManifest).rust-std
      ];
      craneLibStatic = pkgs.craneLib.overrideToolchain toolchain;
      args =
        commonArgs
        // {
          pname = "${pname}-static";
          buildInputs = [ ];
          cargoExtraArgs = "-p ${pname}";
          doCheck = false;
          CARGO_BUILD_TARGET = target;
          "CARGO_TARGET_${pkgs.lib.toUpper targetEnv}_LINKER" = "${cc}/bin/${cc.targetPrefix}cc";
          # Three dependencies compile C through the `cc` crate: `ring`, the
          # bundled sqlite (`rusqlite`, via wayfinder-server) and the vendored
          # libdbus. Left to itself `cc` picks the sandbox's `cc`, which is
          # stdenv's *glibc* compiler, and objects built against glibc's
          # headers do not link into a musl binary. This points it at the musl
          # one the linker above is.
          "CC_${targetEnv}" = "${cc}/bin/${cc.targetPrefix}cc";
        }
        # Only for that C. GCC compiles aarch64 atomics into calls to libgcc
        # helpers (`__aarch64_ldadd4_sync`, ...) by default, and Rust's static
        # musl link passes `-nodefaultlibs`, so libgcc is never searched: without
        # this the link fails on libdbus's `_dbus_atomic_inc`. Inline atomics
        # emit the baseline LL/SC sequence, so they need nothing newer than
        # ARMv8.0. x86_64 has no outline atomics, hence aarch64 only.
        // pkgs.lib.optionalAttrs static.stdenv.hostPlatform.isAarch64 {
          "CFLAGS_${targetEnv}" = "-mno-outline-atomics";
        };
    in
    craneLibStatic.buildPackage (
      args
      // {
        # Deliberately built from `args`, which carries no identity.
        cargoArtifacts = craneLibStatic.buildDepsOnly (args // { src = depsSrc; });
      }
      // pkgs.lib.optionalAttrs (buildVersion != null) {
        WAYFINDER_BUILD_VERSION = buildVersion;
      }
      // pkgs.lib.optionalAttrs (buildCommit != null) {
        WAYFINDER_BUILD_COMMIT = buildCommit;
      }
    );

  wayfinder-tap-static = mkWayfinderStatic "wayfinder-tap";
  wayfinder-ctl-static = mkWayfinderStatic "wayfinder-ctl";
  wayfinder-tui-static = mkWayfinderStatic "wayfinder-tui";

  # The node firmware the rig flashes before its tests (design 43 §4.7 step
  # 3), stamped with the same identity as the archive. See `./firmware.nix`.
  inherit
    (import ./firmware.nix {
      inherit
        pkgs
        src
        buildVersion
        buildCommit
        ;
    })
    firmware-nrf52840-dk
    firmware-stm32wl55-nucleo
    firmware-esp32
    firmware-esp32s3
    firmware-esp32c6
    firmware-check-esp32
    firmware-check-esp32s3
    firmware-hil
    ;

  # The HIL rig's tests as one prebuilt `cargo nextest archive` (design 43
  # §4.4), carrying the firmware its flash step writes. See
  # `libs/wayfinder-hil/nix/archive.nix`.
  wayfinder-hil-archive = import ../libs/wayfinder-hil/nix/archive.nix {
    inherit
      pkgs
      commonArgs
      depsSrc
      buildVersion
      buildCommit
      ;
    firmware = firmware-hil;
  };

  # The Wireshark/tshark Lua dissector (`libs/wayfinder-shark`), packaged as a
  # plugin *directory* rather than a bare file, so anything that scans one
  # finds it. Nothing but the `.lua` lands in the output; the build input is
  # all of `src`, so this re-copies its one file on any change to a crate,
  # which costs a second.
  wayfinder-shark = pkgs.runCommandLocal "wayfinder-shark" { } ''
    install -Dm444 ${src}/libs/wayfinder-shark/wayfinder.lua \
      $out/lib/wireshark/plugins/wayfinder.lua
  '';

  # `tshark` and `termshark` with the dissector already loaded.
  #
  # Wireshark finds its global plugin directory by walking up from the *real*
  # path of the running executable (`PLUGIN_DIR` is compiled in relative to an
  # install prefix, and the prefix is derived from `/proc/self/exe`), so this
  # copies the tshark binary into a prefix of our own whose
  # `lib/wireshark/plugins` holds Wireshark's plugins *and* ours. A copy, not a
  # symlink and not a wrapper: a symlink resolves back to Wireshark's own
  # prefix, which is the one place we cannot add a file to.
  #
  # The tidier-looking `WIRESHARK_PLUGIN_DIR` does not work here, and fails in
  # the case this exists for. Wireshark ignores every path environment variable
  # when it starts with special privileges, and `started_with_special_privs()`
  # counts a real uid of 0 (`wsutil/privileges.c`) — so the variable is honoured
  # for an ordinary user and silently dropped for the root shell an operator
  # debugging a node is usually sitting in. `nix/tests/simple.nix` asserts the
  # root case for that reason.
  #
  # `-X lua_script:` is out for the same reason, one level up: user scripts sit
  # behind the same privilege gate (`epan/wslua/init_wslua.c`), while the global
  # plugin directory is loaded unconditionally.
  #
  # Both are `hiPrio` because they install binaries under the stock names: a
  # system that also pulls in plain `wireshark-cli`
  # (`programs.wireshark.enable`) or `termshark` would otherwise resolve the
  # collision by whichever landed in `environment.systemPackages` first, and
  # silently hand the operator a tshark that decodes mesh frames as an
  # unstructured `eth` payload.
  wayfinder-tshark = pkgs.lib.hiPrio (
    pkgs.runCommandLocal "wayfinder-tshark" { } ''
      mkdir -p $out/bin $out/lib/wireshark/plugins

      # The whole CLI suite, so this package stands in for `wireshark-cli`
      # rather than beside it. `dumpcap` is not optional company: tshark spawns
      # it for every live capture and nixpkgs patches the lookup to go through
      # `PATH` first (`lookup-dumpcap-in-path.patch`, so a setcap wrapper can
      # win), falling back to this prefix. A node that installs a lone tshark
      # has it in neither place, and every `tshark -i` there dies with
      # "Couldn't run dumpcap in child process: No such file or directory".
      #
      # These stay symlinks and so resolve against Wireshark's own prefix,
      # which is right for all of them: `dumpcap` and friends do not dissect.
      # `rawshark`/`sharkd` do, and do not see the dissector for the same
      # reason — nothing here drives them.
      ln -s ${pkgs.wireshark-cli}/bin/* $out/bin/

      # tshark itself has to be a real copy living in *this* prefix. Removed
      # first because `cp` over the symlink would write through it, into a
      # read-only store path.
      rm $out/bin/tshark
      cp ${pkgs.wireshark-cli}/bin/tshark $out/bin/tshark

      # The rest of the prefix tshark resolves against — its data files and its
      # extcap helpers — is shared with the package the binary came from.
      ln -s ${pkgs.wireshark-cli}/share $out/share
      ln -s ${pkgs.wireshark-cli}/libexec $out/libexec

      # Wireshark's own plugins (the versioned subdirectory of dissector,
      # codec and wiretap `.so`s) alongside the dissector. Linking only ours
      # would take Wireshark's off the search path with it.
      ln -s ${pkgs.wireshark-cli}/lib/wireshark/plugins/* $out/lib/wireshark/plugins/
      ln -s ${wayfinder-shark}/lib/wireshark/plugins/wayfinder.lua $out/lib/wireshark/plugins/
    ''
  );

  # termshark shells out to `tshark` for every decode and finds it on `PATH`,
  # so it needs no plugin knowledge of its own — only ours ahead of the plain
  # one its own nixpkgs wrapper appends.
  wayfinder-termshark = pkgs.lib.hiPrio (
    pkgs.runCommandLocal "wayfinder-termshark" { nativeBuildInputs = [ pkgs.makeWrapper ]; } ''
      makeWrapper ${pkgs.termshark}/bin/termshark $out/bin/termshark \
        --prefix PATH : ${wayfinder-tshark}/bin
    ''
  );

  # The web dashboard is built by `cargo-leptos`, not plain `cargo`, because it
  # compiles the crate twice: the axum server for the host and a hydration
  # bundle for wasm32. That needs a toolchain carrying wasm32's `rust-std`,
  # which nixpkgs' rustc does not — so this package gets its own crane
  # instance rather than switching the toolchain under `tap`/`tui`/`ctl` and
  # rebuilding all of them.
  # Stable, not the devShell's nightly: nightly 1.99 hits an internal compiler
  # error building tokio at `opt-level=3`, which is exactly what the release
  # build this package performs does. Nothing here needs nightly.
  webToolchain = pkgs.fenix.combine [
    (rust.withComponents [
      "cargo"
      "rustc"
      "rust-src"
    ])
    (pkgs.fenix.targets.wasm32-unknown-unknown.fromManifestFile rustManifest).rust-std
  ];
  craneLibWeb = pkgs.craneLib.overrideToolchain webToolchain;

  wayfinder-web = stamp (
    craneLibWeb.buildPackage (
      commonArgs
      // {
        pname = "wayfinder-web";
        # Deliberately not sharing `cargoArtifacts`: those were built by a
        # different toolchain and for the host target only, so they are of no use
        # to the wasm half and cannot be reused across toolchains anyway.
        cargoArtifacts = craneLibWeb.buildDepsOnly (
          depsArgs
          // {
            pname = "wayfinder-web-deps";
            cargoExtraArgs = "-p wayfinder-web --features ssr";
          }
        );
        doCheck = false;

        # `buildPhaseCargoCommand` below runs `cargo leptos build`, not plain
        # `cargo build --message-format json-render-diagnostics`, so crane's
        # `installFromCargoBuildLogHook` has no `$cargoBuildLog` to work from.
        # Installation is handled explicitly by `installPhaseCommand` instead.
        doNotPostBuildInstallCargoBinaries = true;

        nativeBuildInputs = commonArgs.nativeBuildInputs ++ [
          pkgs.cargo-leptos
          # Generates the JS glue. Pinned to match the `wasm-bindgen` crate pin in
          # `bins/wayfinder-web/Cargo.toml`; wasm-bindgen refuses to run on a
          # version mismatch, so the two move together.
          pkgs.wasm-bindgen-cli_0_2_126
          # `wasm-opt`, which cargo-leptos shells out to for release bundles.
          pkgs.binaryen
          pkgs.makeWrapper
        ];

        # cargo-leptos writes caches under $HOME, which the sandbox does not set.
        buildPhaseCargoCommand = ''
          export HOME=$TMPDIR
          cargo leptos build --release
        '';

        # The binary alone is not runnable: it serves a bundle cargo-leptos emits
        # under `target/site` and locates at runtime through the `LEPTOS_*`
        # environment. Installing the bundle and baking those paths into a wrapper
        # is what makes the package self-contained — `wayfinder-web` on a PATH just
        # works, with no environment for the caller to get right.
        installPhaseCommand = ''
          mkdir -p $out/bin $out/share/wayfinder-web
          cp -r target/site $out/share/wayfinder-web/site

          install -Dm755 target/release/wayfinder-web $out/bin/.wayfinder-web-unwrapped
          makeWrapper $out/bin/.wayfinder-web-unwrapped $out/bin/wayfinder-web \
            --set-default LEPTOS_SITE_ROOT "$out/share/wayfinder-web/site" \
            --set-default LEPTOS_SITE_PKG_DIR "pkg" \
            --set-default LEPTOS_OUTPUT_NAME "wayfinder-web"
        '';
      }
    )
  );
in
{
  inherit
    wayfinder-tap
    wayfinder-tui
    wayfinder-ctl
    wayfinder-hil
    wayfinder-tap-static
    wayfinder-ctl-static
    wayfinder-tui-static
    wayfinder-hil-archive
    firmware-nrf52840-dk
    firmware-stm32wl55-nucleo
    firmware-esp32
    firmware-esp32s3
    firmware-esp32c6
    firmware-check-esp32
    firmware-check-esp32s3
    firmware-hil
    wayfinder-web
    wayfinder-shark
    wayfinder-tshark
    wayfinder-termshark
    ;
}
