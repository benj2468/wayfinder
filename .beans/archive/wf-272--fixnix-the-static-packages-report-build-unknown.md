---
# wf-272
title: 'fix(nix): the *-static packages report build "unknown", so a deployed static node can''t say what it runs'
status: completed
type: bug
priority: normal
tags:
    - 'area::infra'
    - 'effort::S'
created_at: 2026-12-10T06:51:43Z
updated_at: 2026-12-10T15:45:19Z
---

`wayfinder-tap-static`, `wayfinder-ctl-static` and `wayfinder-tui-static` are taken from `nixpkgsUnstamped` (`flake.nix`, the `optionalAttrs ... isLinux` block), so they carry no build identity. Deployed on the HIL rig's NanoPi from `.#packages.aarch64-linux.wayfinder-tap-static`:

```
$ wayfinder-tap --version
wayfinder-tap unknown
$ wayfinder-ctl node-info
...
build: unknown (build could not identify itself)
```

## Why it matters

Every other package goes through the stamped `overlay` precisely "so a running node can say which build it is". The static binaries are the ones that run on the hosts we *don't* control the OS of (Alpine on the NanoPi, anything non-NixOS), which is where knowing the build matters most. `nix/default.nix` notes the published static binaries come from `containers/Dockerfile`'s `builder-static` instead, which does stamp, but design 43 deploys the Nix output, not the container's:

- design 43 §4.4: the rig substitutes what it runs from the R2 cache and never builds;
- design 43 §5 test 6 ("static binary on its target") asserts `--version` and `GetNodeInfo` on the NanoPi. Against the unstamped package the only thing it can assert is "unknown".

## Fix

Expose the static packages from the stamped `nixpkgs` (as the dynamic ones are), keeping the unstamped compile underneath so CI's cache still serves the compile and only the cheap `stamp` wrapper changes per commit. Check the wrapper still leaves the result fully static (no `NEEDED` entry, as `build-static` already checks).

## Failing test first

A `nix build .#packages.aarch64-linux.wayfinder-tap-static` from a clean tree yields a binary whose `--version` reports the commit, not `unknown`; `build-static` or a small check derivation can assert it.

## GitHub discussion

### benj2468 — 2026-12-10

Not planned: the deployment this mattered for, the HIL NanoPi, now runs a Nix store and gets the stamped `wayfinder-tap` via `nix copy` (#279). The `*-static` outputs stay unstamped. They're a link check and a copy-one-file artifact, and design 43 §5 test 6 asserts only that they run. The *published* static binaries from `containers/Dockerfile`'s `builder-static` are already stamped.

### benj2468 — 2026-12-10

Reopened: the NanoPi stays on the static binary (#279 closed), so the static outputs need to identify their build again. The slot-patching approach (#276) and wrappers (which need a store) are both out.

---

_Migrated from GitHub issue [#272](https://github.com/benj2468/wayfinder/issues/272), opened by benj2468._
