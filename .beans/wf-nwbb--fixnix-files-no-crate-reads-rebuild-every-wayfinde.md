---
# wf-nwbb
title: 'fix(nix): files no crate reads rebuild every wayfinder package'
status: completed
type: bug
priority: low
tags:
    - area::ci
    - area::infra
    - effort::S
created_at: 2026-12-29T01:04:14Z
updated_at: 2026-12-30T03:13:40Z
---

The source filter in `nix/default.nix` keeps every `.toml`, `.html`, `.css` and image in the repository, wherever it is. So a commit that touches only `.gitleaks.toml`, `scripts/footprint-budget.toml` or `www/index.html` gives every Nix package a new source, and they all compile again.

Four of the 56 pushes to `main` that ran `build-nixos-tests` were such commits (`3796b8be`, `d0ededd3`, `e891f504`, `4e9d5ddf`), and it took 8 to 11.5 minutes on each, against about 1.4 when the packages are in the cache. Evaluating each commit and its parent confirms it: the source path of `wayfinder-tap-static` differs. For `ba85a629` and `a62cb4ae`, which touch no such file, it does not.

Keep only the top-level directories and files the crates are built from. Find that list by building, not by guessing: `wayfinder-web` reads `assets/logo`, and Cargo needs the manifest of every workspace member.

Measured for wf-pttm: the 300 runs of `ci.yml` from 2026-12-24 19:19 to 2026-12-29 00:42 UTC.



## Summary of Changes

`nix/default.nix` narrows its source to `Cargo.toml`, `Cargo.lock`, `.config`, `assets`, `bins` and `libs` before the filters by file type run. `flake.nix` builds every wayfinder package through that file, and it passes the narrowed source to `nix/firmware.nix`, whose own filter kept every `.toml` too, so the board images and the HIL archive are covered as well.

The flake check `crate-sources` fails if the rest of the repository gets back in.
