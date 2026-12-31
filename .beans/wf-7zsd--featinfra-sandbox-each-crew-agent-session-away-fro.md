---
# wf-7zsd
title: 'feat(infra): sandbox each crew agent session away from crew''s secrets and the network'
status: todo
type: feature
priority: high
tags:
    - type::security
    - agent::infra
created_at: 2026-12-30T20:34:22Z
updated_at: 2026-12-31T13:53:57Z
---

## What

Agent sessions run as the `crew` Unix user, the same user as the orchestrator. Any command an agent runs can read:

- the GitHub App's private key (`~/.config/crew/apps`)
- crew's `gh` login
- crew's Claude login

A prompt-injected agent can copy the App key and act as the App until the key is revoked. The network is also unrestricted: a session can reach the tailnet and `wayfndr.dev`. The per-role deny lists (`scripts/agents/settings*.json`) are not a boundary (`scripts/agents/README.md`). The penetration-tester role (PR #676) makes this matter more, because its job is to attack.

## Proposed

1. Run each session's Bash under Claude Code's sandbox (bubblewrap on Linux):
   - writes only to the worktree, the shared `target/` and the build caches;
   - `~/.config/crew` and `~/.config/gh` not mounted;
   - network through an allowlist: GitHub, crates.io, the Nix caches, Anthropic. The pentest role gets loopback plus GitHub only.
2. Give the session only the short-lived, repo-scoped installation token crew already mints (`crew/src/github.ts:401`), never the key.
3. If the sandbox cannot run `nix develop` (Nix store and daemon socket), the fallback is a second Unix user that holds the key, with sessions running as an unprivileged one.

Containers were considered and rejected:

- `nix develop` needs the store and daemon, and mounting them undoes most of the isolation;
- a shared `target/` is required by the ~6 GB free-disk limit;
- the box has 7.7 GB of RAM.

## Where

The change is mostly in crew (benj2468/crew: the session launcher and `nix/module.nix`), so Ben carries it there. The per-role sandbox settings land in `scripts/agents/` (infra's lane).

## Done when

From inside a session, all of these fail:

- `cat ~/.config/crew/apps/*`
- `gh auth token` showing crew's own login
- `curl https://ca.wayfndr.dev`

`cargo build -p batman` and `gh pr list` still work.
