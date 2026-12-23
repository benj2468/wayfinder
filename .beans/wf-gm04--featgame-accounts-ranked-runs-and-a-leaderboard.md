---
# wf-gm04
title: 'feat(game): accounts, ranked runs and a leaderboard'
status: todo
type: feature
priority: normal
tags:
    - area::sim
    - area::infra
    - type::security
created_at: 2026-12-23T00:30:00Z
updated_at: 2026-12-23T00:30:00Z
parent: wf-g4me
blocked_by:
    - wf-gm01
    - wf-gm03
---

Phase 3 of `docs/design/60-attack-game.md` (§3.3, §4, §5). Starts only if phase 1 passed its fun test. Needs the security-engineer's review.

- [ ] Measure one signed match on Cloudflare first, and correct §4.3's cost estimate.
- [ ] `infra/game/`, an OpenTofu root with its own state: D1, R2, the queue and its dead-letter queue.
- [ ] GitHub sign-in with no scopes, storing no email address, and account deletion.
- [ ] The runner Worker: re-runs every entry on the season's hidden seeds and returns only the mean.
- [ ] The daily caps, enforced before anything is queued.
- [ ] Entries private by default, the triage list, and the `/status` page.
- [ ] The simulator runs a stored bot, so a winning attack can be reproduced in `sim/`.

Ben's: Workers Paid and its spending limit, the GitHub OAuth app, the three secrets, `tofu apply`, and the wording of the terms.
