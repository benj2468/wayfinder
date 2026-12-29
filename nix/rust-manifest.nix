# The stable Rust everything we ship is built with: the static binaries, the web
# dashboard, the firmware on an upstream target, and the `justfile`'s
# `stack-budget-*` gates (`_ci-rust`). Hand it to fenix's `fromManifestFile`.
#
# Pinned by release rather than taken from fenix's `stable`, so that it moves on
# purpose and never as a side effect of a `flake.lock` bump. CI's image and the
# containers name the same release in their `FROM rust:` lines
# (`containers/testenv.Dockerfile`, `containers/Dockerfile`), so bump all three
# together. For the hash:
#
#   nix-prefetch-url https://static.rust-lang.org/dist/channel-rust-<version>.toml
#
# Not on this pin: the devShell, which stays on fenix's nightly for `cargo fuzz`
# and `rustfmt.toml`'s unstable options; the Xtensa boards, which build on
# Espressif's fork (`./esp-toolchain`); and the packages nixpkgs' own rustc
# builds.
#
# `builtins.fetchurl` and not fenix's `toolchainOf`, which fetches the manifest
# with a derivation: reading that is import-from-derivation, and would need a
# builder for every system the flake is evaluated for.
builtins.fetchurl {
  url = "https://static.rust-lang.org/dist/channel-rust-1.100.1.toml";
  sha256 = "sha256-W3A3rtdDaQW5yOvFr5JVTfngRUCKKUqPCPIW/3aH0nM=";
}
