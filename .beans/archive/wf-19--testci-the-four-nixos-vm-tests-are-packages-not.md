---
# wf-19
title: 'test(ci): the four NixOS VM tests are packages, not checks — CI never runs them'
status: completed
type: task
priority: low
tags:
    - 'area::infra'
    - 'effort::M'
    - 'type::test-ci'
created_at: 2026-09-28T04:40:14Z
updated_at: 2026-09-28T05:40:06Z
---

> Imported from GitLab wf-17, opened 2026-08-27.

## Summary

The four NixOS VM tests — `nix/tests/simple.nix`, `ethernet-egress.nix`,
`ca-provider.nix`, `vpn-data-plane.nix` — are exposed in `flake.nix` under
`packages` (flake.nix:415-425), not under `checks`. CI's only Nix job is
`lint:nix`, which runs `nix flake check`. That builds `checks.*` and merely
*evaluates* `packages.*`, so **none of the four VM tests has ever actually run
in CI.**

These are the repo's only end-to-end deployment tests: they are what covers the
NixOS module's privilege derivation, the no-local-egress CA posture, ethernet
egress, and real mesh traffic over a real Tailscale tunnel. All of it is
currently proven only by whoever remembers to run `nix build .#wayfinder-...`
by hand.

## How this surfaced

The split-horizon removal (floods now go out every interface, including the
ingress one) was the kind of change these tests exist to catch — the VPN hub and
any radio with a hidden terminal were being black-holed. The tests were green
locally and irrelevant to the pipeline.

## What's needed

- [ ] Move the four VM tests into `checks.<system>` (keeping `packages` aliases
      if the `nix build .#name` ergonomics are wanted), **or** add an explicit CI
      job that `nix build`s each one.
- [ ] Decide where they run in the pipeline. They are heavy (each boots one or
      more VMs), so a separate stage or a merge-request-only rule is probably
      right rather than gating every push.
- [ ] Confirm the runner can actually do nested virtualisation / KVM — if not,
      that constraint is the real finding and should be recorded here instead.

## Note

`lint:nix` passing today says only that the flake *evaluates*. That is worth
keeping, but it should not be mistaken for the VM tests having run.

## GitHub discussion

### benj2468 — 2026-09-28

> GitLab comment, 2026-09-27.

Findings from trying it in GitLab !209: **Runner finding (the issue's third checkbox): the `docker` runner cannot sandbox a Nix build, so these tests cannot run on it as configured.**

- Job 9513 (`simple`, 33 min): built the whole workspace and the test driver, then failed on the test derivation: `feature 'uid-range' is only supported in sandboxed builds`. Nix had silently fallen back to unsandboxed builds.
- Job 9532, same job with `sandbox-fallback = false`, failed in 64 s: `this system does not support the kernel namespaces that are required for sandboxing`.

So the job container cannot create kernel namespaces. My assumption that the runner is privileged (because `deploy` runs `docker:dind`) was wrong, or at least doesn't hold for this job. KVM turned out not to be the issue: these are nspawn container tests, and what they need is `uid-range`, which requires a working sandbox.

Options, all runner-side:
1. `privileged = true` on the runner that picks up this job (a dedicated tag such as `nix-privileged` would keep it off the general runners).
2. A shell-executor runner on a NixOS host with `nix.settings.auto-allocate-uids` and `system-features` including `uid-range`. This is the most natural fit, since it could also keep a warm store.
3. Accept that they run by hand only, and close wf-19 with this finding.

Also: each run rebuilds the whole workspace from source (~30 min per test, before any container boots), because CI has no Nix binary cache. A cache (Attic/Cachix, or option 2's persistent store) would be worth doing before running all four on every merge.

Marking GitLab !209 as draft until the runner question is settled: as written it would run automatically on `main` and fail every time.

### benj2468 — 2026-09-28

Fixed: the four NixOS tests now run on every push to `main` (and on demand via the `nixos` workflow input) as `test-nixos`, after a shared `build-nixos-tests` job builds their drivers once. All four passed on main, most recently in https://github.com/benj2468/wayfinder/actions/runs/36380686152.

---

_Migrated from GitHub issue [#19](https://github.com/benj2468/wayfinder/issues/19), opened by benj2468._
