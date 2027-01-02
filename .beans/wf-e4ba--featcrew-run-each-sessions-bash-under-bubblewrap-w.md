---
# wf-e4ba
title: 'feat(crew): run each session''s bash under bubblewrap, with an installation token instead of the app key'
status: draft
type: feature
priority: high
tags:
    - agent::infra
created_at: 2027-01-02T07:22:58Z
updated_at: 2027-01-02T07:32:04Z
---

crew's half of wf-7zsd, for Ben to carry to benj2468/crew. It is `draft` because no role here can do it: it waits for Ben.

## What crew must do

1. **Hand the session a token, not the key.** crew already mints a repo-scoped installation token (`src/github.ts`). Mint it before the session starts and pass it in the environment (`GH_TOKEN`). Then the session's `gh` and `git push` need neither `~/.config/crew` nor `~/.config/gh`. The token lasts an hour, so a run allowed to go longer than that (`limits.runTimeout`) needs it refreshed from outside the sandbox.
2. **Run the session's Bash under bubblewrap.** Use Claude Code's own sandbox (`sandbox` in the role's settings, which wraps only Bash) rather than a `bwrap` around the whole `claude` process: `claude` needs its login, and its Bash children do not. Measured on this host (aarch64, 2027-01-02, bubblewrap 0.13.1 from the store, user namespaces on) with `--ro-bind / /` and `--tmpfs $HOME`, these binds are enough for `nix develop` to enter the devShell and `cargo build -p batman` to build:
   - read-write: the worktree; `~/.local/state/wayfinder-agents/shared` (the shared `target/`); the main checkout's `.git`, where a worktree's git dir lives (`nix develop` cannot open the flake without it); `~/.cargo`; `~/.cache/nix` (without it every session unpacks the flake inputs again).
   - `TMPDIR=/tmp`, on a fresh tmpfs. A `TMPDIR` inherited from an outer `nix develop` points at a directory the sandbox does not have.
   - `/nix` read-only is enough under raw bubblewrap: the daemon socket still connects. **Unverified under Claude Code's `sandbox` setting**, which is not a free-form bind list: it has its own read and write path rules, and on Linux it restricts Unix sockets unless told to allow them. The daemon socket is what the conclusion rests on, so wf-7zsd's second-user fallback stays open until `nix develop` and the probe have been run under the `sandbox` setting itself.
   - not mounted: `~/.config/crew`, `~/.config/gh`, `~/.claude/.credentials.json`.
3. **Send the network through an allowlist**: GitHub, crates.io and static.crates.io, the Nix caches (cache.nixos.org and the R2 cache), PyPI for `uv`, and Anthropic. The pentest role gets loopback and GitHub only.

## What the nix daemon still allows

A sandboxed session can still ask the daemon to build a derivation. Builds run as `nixbld` users, so they cannot read crew's files. But a fixed-output derivation has the network, so the allowlist does not hold for one. This is a known limit, not part of the boundary.

## How to tell that it works

Inside a session, `python3 scripts/agents/sandbox-probe.py` exits 0. Today it exits 1: every secret above is readable, and the CA, the tailnet's control plane (`vpn.wayfndr.dev`) and the tailnet itself are reachable. `nix develop`, `cargo build -p batman` and `gh pr list` still work.
