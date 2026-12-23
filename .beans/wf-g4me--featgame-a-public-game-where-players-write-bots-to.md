---
# wf-g4me
title: 'feat(game): a public game where players write bots that attack the mesh'
status: scrapped
type: feature
priority: normal
tags:
    - agent::ml
    - area::sim
created_at: 2026-12-22T22:05:00Z
updated_at: 2026-12-23T01:45:00Z
---

A game on its own subdomain (working name `game.wayfndr.dev`). Players write bots that attack a simulated mesh of real Wayfinder routers, and score by how much traffic they stop. Every match is kept, and the attacks that work become regression scenarios and training data. The better the players get, the better the router has to get.

**Players attack the real router.** Every defending node runs the shipped routing code, as in the sandbox (design 42). Bot against bot can come later. It is not the point, because it teaches the router nothing.

## First task: the design doc

This crosses lanes and adds the project's first public backend, so write `docs/design/NN-attack-game.md` (`Status: Proposed`) and stop there. Phases 1 to 4 below are the proposed split. File one bean per phase, blocked by this one, in the design PR.

What exists to build on:

- `libs/wayfinder-sandbox`: the engine, already wasm, seeded and bit-for-bit reproducible, with jammers and kill/revive events.
- `www/sim/sandbox/`: the editor, playback and share links.
- `sim/src/wayfinder_sim/adversary.py`, `insider.py`, `forge.py` and `sim/scenarios/red_team.py`: the attacker models and the attacks already known.
- `ml/`: the attack features and training code.

## Phases

1. **Daily challenge, in the browser.** One map, seed and attack budget a day, the same for everyone. The player places jammers and node kills within the budget. Score is the delivery lost against the same seed unattacked. No account and no backend. This phase tests whether it is fun: if it is not, stop here.
2. **Bots.** A bot is code called on a fixed tick. It sees only what its own radios could hear, and answers with actions: move, jam, transmit, stay quiet. Practice runs locally.
3. **Accounts, ranked runs and a leaderboard.** The server re-runs every ranked entry and never trusts a score sent by a client.
4. **MCP server.** A player signs in with their account and has their own agent write the bot. Tools: read the rules, submit a bot, run a practice match, fetch a replay.

## Questions the design must settle

- **Mesh authentication.** The sandbox has none (design 42 §2 non-goals). Without it, a bot that transmits forged frames wins trivially and teaches nothing, so phase 2 needs authenticated nodes in the engine first. Phase 1 does not.
- **The bot interface.** What a bot observes and may do per tick, its limits (CPU, memory, message size) and its determinism. It must never read engine state its radios could not hear.
- **Running strangers' code.** Where ranked bots run, how they are isolated and what a run can cost. Wasm with fuel and memory limits is the starting point. This is a new trust boundary and needs the security-engineer's review.
- **Hosting and sign-in.** Which host and which identity provider, kept apart from the mesh's certificate provider and dashboard. `infra/`, DNS, secrets and spend are Ben's.
- **Ranked limits.** A cap on submissions per player, so the leaderboard does not go to whoever spends the most compute.
- **Scoring.** Average several hidden seeds for ranked play, so an entry cannot be tuned to one seed's luck.

## Keeping and using the data

- Store the inputs of each match, not only the result: scenario, seed, bot, and the router and engine versions. A replay needs the engine version it ran on, so say how old versions stay runnable.
- A winning attack is first **reproduced in the Python simulator**. One that works only in the sandbox is an engine bug, filed as such, and stays out of the training set.
- A reproduced attack becomes a regression scenario, and a router weakness gets its own bug bean. Training comes after that, with held-out attacks to check that a model generalises.
- Player submissions are untrusted input to the dataset. Consider poisoning: someone can submit matches meant to teach the model a wrong lesson.
- The terms a player accepts must cover storing entries and training on them. Collect no more personal data than sign-in needs, and provide deletion. Ben approves the wording.
- **Disclosure.** Entries can hold working attacks on real deployments. Keep a novel protocol attack's replay and bot private until it is triaged and fixed.

## Not in scope

- Attacking any real node or network. Matches run only in the simulator.
- Changing the router. Fixes go through their own beans and lanes.

## Done when

- [ ] The design doc is merged, with the questions above settled
- [ ] Each phase has its own bean
- [ ] Phase 1 is live and linked from the sandbox
- [ ] Phases 2 to 4 are shipped, or dropped with the reason recorded here
- [ ] At least one player's attack has become a regression scenario in `sim/`

## Reasons for Scrapping

Moved, not dropped. On 2026-12-23 Ben decided to build the game as a side project in its own repository, `benj2468/wayfinder-game`, without a design doc (#506, closed). The simulator engine stays here, and the game pins a commit of it. The engine work that bots will need is wf-gm02.
