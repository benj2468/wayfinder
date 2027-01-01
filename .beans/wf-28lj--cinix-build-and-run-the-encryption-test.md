---
# wf-28lj
title: 'ci(nix): build and run the encryption test'
status: todo
type: task
priority: normal
tags:
    - agent::infra
created_at: 2027-01-01T19:14:40Z
updated_at: 2027-01-01T19:14:40Z
---

#743 adds the NixOS test `nix/tests/encryption.nix` (flake output `wayfinder-encryption`, `flake.nix:741`) but may not edit `.github/`. Wire it into CI in two places in `.github/workflows/ci.yml`: add `.#wayfinder-encryption.driver` to `build-nixos-tests`'s `nix build` list (the driver list near line 895), and add `encryption` to `test-nixos`'s `matrix.test` (near line 926). The first alone builds the driver and never runs `testScript`. Cost: one more `test-nixos` leg, on `main` pushes and `workflow_dispatch` with `nixos` only. The test has never run: the first run should be a dispatch on a branch, not `main`.
