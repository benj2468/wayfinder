---
# wf-gm05
title: 'feat(game): an mcp server so an agent can play'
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
    - wf-gm04
---

Phase 4 of `docs/design/60-attack-game.md` (§3.4): `/mcp` on the game's Worker, with the player signing in through the same GitHub login.

- [ ] The tools `read_rules`, `submit_bot`, `practice` and `get_replay`, with the page's limits and a cap on practice, which costs CPU here.
- [ ] Text a player wrote is returned in its own field, marked untrusted.
- [ ] A test with a real MCP client that signs in, submits a bot and reads its score.
