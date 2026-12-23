---
# wf-gm03
title: 'feat(sandbox): run an attacker bot inside a match'
status: todo
type: feature
priority: normal
tags:
    - area::sim
created_at: 2026-12-23T00:30:00Z
updated_at: 2026-12-23T00:30:00Z
parent: wf-g4me
blocked_by:
    - wf-gm01
    - wf-gm02
---

The second half of phase 2 of `docs/design/60-attack-game.md` (§3.2). Needs the security-engineer's review: it runs code we did not write.

- [ ] Attacker radios in the engine: not nodes, on the same medium, able to move, with a transmit energy budget (a port of `adversary.py`).
- [ ] The bot host on a pinned `wasmi`: no imports, and the module, memory and fuel limits of §3.2, with stack and table limits set explicitly. A new instance per match. Tests for a bot that loops for ever, traps, asks for too much memory, or returns a bad pointer.
- [ ] A test that a bot is told only what its radios decoded.
- [ ] The action log, and a replay from it that needs no bot and gives the same score.
- [ ] Practice in the browser and through `just game-play`, with an example bot in Rust.
