---
# wf-ldt9
title: 'fix(nix): a change to a fuzz or board manifest recompiles every dependency of the host packages'
status: completed
type: bug
priority: low
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-30T09:14:09Z
updated_at: 2026-12-30T17:44:02Z
---

Changing a `Cargo.toml` that no host package builds from still changes the dependency build (`buildDepsOnly`) of the Nix host packages, so all their third-party crates recompile.

**Seen in CI.** #658 added one `[[bin]]` to `libs/wayfinder/fuzz/Cargo.toml` and changed no dependency. Its run (52682195807) rebuilt `wayfinder-tap-static-deps` on both architectures: `build-static` took 364 s on aarch64 and 313 s on x86_64, against about 105 s and 120 s on the runs around it.

**Reproduced.** `nix eval --raw .#wayfinder-tap-static.cargoArtifacts.drvPath` changes when a `[[bin]]` is added to that fuzz manifest, or a feature to `bins/wayfinder-esp32c6/Cargo.toml`. It does not change for a comment in the fuzz manifest or for the board's `Cargo.lock`.

**Cause.** The source filter in `nix/default.nix` keeps the crates outside the root workspace (the boards, `libs/*/fuzz`), and crane keeps every manifest it finds when it makes the dependency-only source.

**How often.** 4 of the 246 commits on `main` from 2026-12-16 to 2026-12-30 touched a manifest of this kind and neither the root `Cargo.lock` nor any other manifest, so that is the most it can have cost.

**Fix.** Leave those crates out of the host packages' source. Do it after #656, which changes the same filter, and keep them in the firmware packages' source. Check that cargo still loads the root workspace without them.

Done when the `drvPath` above stays the same for both edits, held by a flake check like #656's `crate-sources`, and the host packages still build.

## Summary of Changes

The host packages' dependency builds now take their source from `depsSrc`
(`nix/default.nix`), which is `commonArgs.src` without any directory that holds
a `Cargo.toml` but is not a root workspace member (read from the root
`Cargo.toml`). All four use it: `cargoArtifacts` and the static packages' and
`wayfinder-web`'s dependency builds in `nix/default.nix`, and the HIL archive's in
`libs/wayfinder-hil/nix/archive.nix`. The packages themselves still build from the
full source, because `wayfinder-hil`'s tests `include_str!` the board manifests.

`nix eval --raw .#wayfinder-tap-static.cargoArtifacts.drvPath` now stays the same
when a `[[bin]]` is added to `libs/wayfinder/fuzz/Cargo.toml` or to
`bins/wayfinder-esp32c6/Cargo.toml`, and still changes for a new feature in a
member's manifest. The `deps-sources` flake check (`flake.nix`) holds this.
`wayfinder-tap-static` and the HIL archive's dependency build were built on
aarch64-linux from the narrowed source.
