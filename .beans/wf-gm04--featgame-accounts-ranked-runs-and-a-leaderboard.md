---
# wf-gm04
title: 'feat(game): accounts, ranked runs and a leaderboard'
status: todo
type: feature
priority: normal
tags:
    - area::sim
    - area::infra
created_at: 2026-12-23T00:30:00Z
updated_at: 2026-12-23T00:30:00Z
parent: wf-g4me
blocked_by:
    - wf-gm01
    - wf-gm03
---

Phase 3 of `docs/design/60-attack-game.md` (§3.3, §4, §5). Starts only if phase 1 passed its fun test. Needs the security-engineer's review.

It must cost nothing to run (Ben, 2026-12-23).

- [ ] Measure first: one signed match on an `E2.1.Micro`, and sign-in and a 512 KiB upload inside the free Worker's 10 ms. Set the daily cap from the result.
- [ ] `infra/game/`, an OpenTofu root with its own state: D1 and the runner VM, in a network apart from the certificate authority's, limited to Always Free sizes.
- [ ] `nix/machines/game-runner`.
- [ ] GitHub sign-in with no scopes, storing no email address, and account deletion.
- [ ] The runner: pulls entries from the Worker, opens no port, runs each match in its own sandboxed process with a time limit that covers loading the module, re-runs every entry on the season's hidden seeds and returns only the mean.
- [ ] The daily caps, enforced before an entry is stored.
- [ ] Entries private by default, the triage list, and the `/status` page.
- [ ] The simulator runs a stored bot, so a winning attack can be reproduced. Only on the runner VM, in the same process sandbox. A player's `.wasm` never enters the repository.

Ben's: `tofu apply` and the VM install, the GitHub OAuth app, the secrets, and the wording of the terms.
