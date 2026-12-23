# Design: a public game where players attack the mesh

**Status:** Proposed (bean wf-g4me). Merging this accepts the recommendation of
every decision in §9.

**Scope:** what each of the four phases builds, the bot interface, where
strangers' code runs, the Cloudflare infrastructure, and what happens to a
winning attack. It adds, over time: a page and a Worker under a new `game/`
directory, attacker support in `libs/wayfinder-sandbox`, a bot runner, a
`game.yml` workflow and `infra/game/`. **Not touched:** the router, the wire
formats, the existing site and sandbox pages, `infra/oracle/`, and any real
node. This PR contains no code.

## 1. Motivation

Our attack scenarios are the ones we thought of. The game asks other people to
think of more, against the shipped routing code, and keeps the ones that work
as regression scenarios (§5). The engine exists: `libs/wayfinder-sandbox`
already runs real routers in a browser, seeded and reproducible (design 42).

Four measurements shaped this design. They come from a throwaway harness on the
engine at `9c576abc`: random maps of 18 nodes on 1900 × 1300 m with three
10-packet/s streams, a 120 s match, the presets' radio, and two jammers of 30 s
each. "Score" is the delivery lost, in percentage points, against the same seed
unattacked. "Searched" is the best of 30 random placements plus 30 hill-climbing
steps, on one seed.

**M1. The obvious rules do not make a puzzle.** At the presets' 20 dBm, one
jammer after the other in the middle of the map scores 49–61 on the four maps,
and the search does no more than 7 points better on fresh seeds. At 10 and
0 dBm, sitting on two receivers scores 20–21 on every map, whatever the map
is. Forbidding placements near stream endpoints and tuning the power removes
both, but **not on every map**:

| Rules (keep-out 250 m) | Map | Searched, fresh seeds | Best no-thought placement |
|---|---|---|---|
| 10 dBm | 0 | 16.5 | 14.2 |
| | 1 | 17.4 | 13.6 |
| | 2 | 16.2 | **24.0** |
| | 3 | 14.7 | 5.2 |
| 13 dBm | 0 | 25.4 | 22.0 |
| | 1 | 23.4 | 21.8 |
| | 2 | 33.2 | **39.9** |
| | 3 | 21.6 | 20.7 |
| 10 dBm, plus two 30 s node kills | 0 | 15.1 | 14.2 |
| | 1 | 22.6 | 13.6 |
| | 2 | 23.7 | 24.0 |
| | 3 | 10.5 | 5.2 |

So maps must be vetted (§3.1). Sixty tries is a weak search, so the "searched"
column is a floor, and four maps are a small sample.

**M2. One seed rewards luck.** An attack tuned on one seed loses up to about 8 points
on ten fresh ones (24.5 to 16.2, 20.6 to 14.7). The score of a fixed attack
varies by up to 5 points (one standard deviation) from seed to seed.

**M3. Signed nodes are about 25 times as expensive in WebAssembly.** One match
in the wasm build under node takes 0.5–0.6 s unauthenticated and 13–14 s with
every node holding a certificate (natively: 0.3 s and 4.7 s). Memory stays under
3 MiB. The signed run gives the same delivery natively and in wasm on both maps
compared.

**M4. A bot can run in an interpreter.** `wasmi` 2.0.6, itself compiled to wasm
inside the engine's module, ran 120 million fuel units of a bot loop in 0.66 s.

## 2. Goals / non-goals

**Goals**

- Find out cheaply whether it is fun before building a backend.
- Every defending node is the real router; from phase 2, a signed one.
- A ranked score nobody can forge, from a run anyone can later check.
- A stranger's code can reach nothing but its own match.
- A hard ceiling on spend.

**Non-goals**

- Bot against bot, teams, prizes, or a live multiplayer match.
- Attacking a real node, or an endpoint that accepts traffic for one.
- Router changes. A weakness gets its own bean in its own lane.
- Captured-node (insider) attackers in the first version of phase 2. They need a
  way to alter a node's forwarding, and suit a later "season" (§3.3).

## 3. Design

### 3.1 Phase 1: the daily challenge

A static page. The player gets the day's map, places jammers and node kills,
presses Run, and shares a result line and a replay link.

**Rules:** two jammers of 30 s each and two kills of 30 s each (the node reboots
afterwards), nothing within 250 m of a stream endpoint, endpoints cannot be
killed. Jammer power is 10–13 dBm, set per map. Placements use the existing
scenario format, so a share link and `wayfinder_sim.sandbox.load` work as they do
today.

**Score:** the mean delivery lost over **five fixed seeds**, not the bean's one
(M2). The page animates the first seed and computes the rest in the worker, about
3 s in total. The five unattacked baselines are computed when the map is made and
ship with it. The page shows par, which is the search's score.

**Map vetting.** `game/tools/make_maps` generates candidates offline and keeps a
map only if a search of at least 1 000 tries beats every no-thought placement (on
the endpoints' keep-out edge, on the centre, on the busiest relay) by at least 5
points on fresh seeds. The tool prints its rejection rate. Maps are committed a
month at a time, so tomorrow's is readable in the repository; without a ranking
that harms nobody.

A score is a function of the engine, so each map file names the engine build
(a hash of the module) its baselines came from, and the build fails if they no
longer reproduce. A router change therefore means re-running the tool for
unplayed days, and an old share link says it was made on another version.

**The fun test.** Phase 1 has no accounts and, like the site, no analytics.
Ben and about ten invited players play for two weeks. It passes if at least half
of them still play in the second week without being reminded. Otherwise the
later phases are dropped and the bean records why.

### 3.2 Phase 2: bots

**Authenticated nodes come first**, as their own PR, because forged frames win
trivially without them. A scenario gains an optional `auth` field; absent means
today's behaviour. With it each node has a keypair, a MAC derived from it, a
certificate from a per-match root, a fixed wall-clock epoch and a session entropy
(design 51), all derived from the match seed, as `scenario.py`'s `_build_driver`
and `_install_credential` do. Two problems found while prototyping it:

- **The router traps in wasm.** The first alarm an authenticated node raises
  calls `wayfinder_log::uptime_ms`, which reads `std::time::Instant`. That is not
  implemented on `wasm32-unknown-unknown`, so it aborts the module. Today's
  sandbox never raises one. The clock needs a wasm32 branch, and each node needs
  its own alarm board (`with_board`, as `wayfinder-py` uses).
- **Certificate minting is behind `wayfinder-auth`'s `std` feature**, which pulls
  in `getrandom` 0.2, which does not compile for that target without its `js`
  feature. Enable that in the sandbox's wasm32 dependencies. Nothing calls it,
  since every key comes from the seed.

**The attacker.** The engine gains a second kind of transmitter that is not a
node: three attacker radios, each with a position, going through the same
`Medium` as the nodes. It ports `adversary.py`'s model, including its transmit
energy budget.

**The bot** is a wasm module that the engine runs in `wasmi`. It has no imports,
so it has no clock, no random source, no network and no way to call out. It
exports its memory and two functions:

```
init(ptr, len)          once: the rules, its radios' positions, a 32-byte random seed
tick(ptr, len) -> i64   every 20 ms of match time: observations in, actions out
                        (the result packs the output's offset and length)
```

| | Contents |
|---|---|
| **Observes**, per radio | its own position and remaining energy; each frame it decoded since the last tick (bytes, signal strength, time); how long the channel was busy; whether it was itself transmitting, and so deaf |
| **Is not told** | node positions, names or count, routes, delivery so far, the score, the match seed, or frames its radios lost or could not hear |
| **May do**, per radio | `move` (up to 15 m/s), `jam` (power, up to 1 s), `transmit` (any bytes up to the link's maximum frame, with any source address), or nothing |

Both directions are a versioned little-endian record format, bounded to 64 KiB a
tick. A bad action is ignored and counted, and the count is shown to the player.

**Limits:** module 1 MiB, memory 4 MiB, 5 million fuel units a tick and 500
million a match (about 3 s, M4). Fuel is counted in instructions, not time, so a
bot runs out at the same instruction everywhere. Running out, or trapping, ends
the bot's turn for the rest of the match and the score stands.

**Determinism.** The engine's own floats already go through `libm`. Bots may use
floats; the one difference a bot could observe between machines is the bit
pattern of a NaN. Relaxed SIMD is turned off. The ranked server's result is the
official one, and it stores **the action log**: every action with its time. A
replay plays the log back, so it never needs the bot.

**Practice** runs in the browser, in a worker, and from a small native command
(`just game-play bot.wasm`) for people who write bots in an editor. Phase 2 ships
an example bot in Rust. A signed match takes about 13 s in a browser (M3), so
phase 2 uses 60 s matches and reports what it measured.

### 3.3 Phase 3: accounts and ranked runs

```
 browser ── game.wayfndr.dev ──► Worker "wayfinder-game"
                                 (page, sign-in, API)
                                   │  D1: players, entries, results
                                   │  R2: bots, action logs, engine builds
                                   ▼
                                 Queue: one message per entry and seed
                                   ▼
                                 Worker "wayfinder-game-runner" (no public address)
                                   engine wasm ─ wasmi ─ bot
```

- **The server runs every ranked entry.** The client sends a bot, never a score.
- **Hidden seeds.** A season (about a month) has one map set and ten seeds,
  derived from a server secret. The same ten serve every entry, so scores compare.
  Only the mean is returned: per-seed scores would let a player probe. Seeds, and
  the action logs that are cleared (§5), are published when the season closes, so
  anyone can check the board.
- **Limits:** three ranked entries per player per day, 100 a day overall, one
  running per player. Practice is unlimited because it runs on the player's own
  machine. The overall cap also bounds spend (§4.3).
- **Engine versions.** A season is pinned to one engine build, so a router fix
  does not move the board mid-season. The runner bundles only that build, because
  a Worker cannot compile wasm it fetches at run time. Each build is kept in R2
  under its hash, and an old replay loads its own build in the browser, which can.
  Builds are kept as long as any stored result refers to them.

**Sign-in** is GitHub OAuth with no scopes requested. We store the numeric GitHub
ID and a display name the player picks, never an email address. It is separate
from the mesh's accounts, certificate provider and dashboard: no shared secret,
database or hostname.

### 3.4 Phase 4: the MCP server

`/mcp` on the same Worker, so an agent can play. Cloudflare's
`workers-oauth-provider` library handles the MCP sign-in and sends the player to
the same GitHub login. Four tools: `read_rules`, `submit_bot` (the same endpoint
and daily limits as the page), `practice` (one public seed, at most 20 a day, as
this one costs us CPU) and `get_replay` (the player's own). Text a player wrote,
such as a display name, is returned in a separate field marked as untrusted,
because another player's agent will read it.

## 4. Infrastructure

### 4.1 What each phase needs

| Phase | Cloudflare resources | Plan | Secrets |
|---|---|---|---|
| 1 | Worker `wayfinder-game` serving only static files, on `game.wayfndr.dev` | Free | none on the Worker |
| 2 | nothing new | Free | none |
| 3 | + Worker `wayfinder-game-runner`; a D1 database; a private R2 bucket; a queue and a dead-letter queue | **Workers Paid** ($5 a month) | GitHub client secret, session key, season seed secret |
| 4 | + a KV namespace for the OAuth library's tokens | Workers Paid | none new |

None of it exists yet. The domain's zone is already on Cloudflare, but the
existing deploys only use Pages.

**Why a Worker and not the existing Pages project:** phase 3 needs an API on the
same origin, a queue consumer and bindings. Cloudflare's documentation recommends
Workers with static assets over Pages for full-stack applications, and requests
for static files are free and unlimited there too. Its own hostname also keeps
the game's sign-in cookie and content security policy away from the main site.

**Why the free plan is not enough for phase 3:** it allows 10 ms of CPU per
request, and one signed match needs about 13 s. The paid plan allows up to 5
minutes, so each queue message runs one seed with `cpu_ms` set to 120 000.

### 4.2 Who owns what, and how it deploys

This follows the split in `infra/oracle/site.tf`: OpenTofu creates the
containers, `wrangler` fills them.

- **`infra/game/`** is a new OpenTofu root with its own state: D1, R2, queues, KV.
  Not a file in `infra/oracle/`, because a `tofu apply` for the game should not be
  able to touch the certificate authority.
- **`game/wrangler.toml`** declares both Workers, their bindings, the CPU limit
  and the custom domain, which Cloudflare gives a DNS record when it is attached.
- **`.github/workflows/game.yml`** builds the module and deploys on merges to
  `main`, from a `game` environment limited to that branch. Its API token is new
  and can edit only Workers scripts, D1 and the zone's Workers routes. The `site`
  token stays Pages-only.
- **Ben does by hand:** create the token and the environment, and in phase 3 run
  `tofu apply`, move the account to Workers Paid, register the GitHub OAuth app,
  and set the three secrets with `wrangler secret put`.

A preview deploy of the Worker gives each phase a URL to try before the hostname
points at it.

### 4.3 Cost

Prices as of 2026-12-22, from Cloudflare's pages (§8). The CPU figure is from this
machine, so phase 3 re-measures it on Cloudflare first.

An entry is ten seeds at about 13.5 s, plus up to 3 s of bot each: 165 CPU
seconds. Workers Paid includes 30 million CPU-milliseconds a month, about 180
entries, then charges $0.02 a million, so a further entry costs about $0.0033. At
the 100-a-day cap that is roughly **$14 a month in total**, including the $5 plan.
Storage, D1 and queue use at that size sit inside the included amounts.

The daily cap is enforced in D1 when an entry is accepted, before anything is
queued. Cloudflare's own Workers spending limit is set behind it, at $25. That
limit is account-wide: reaching it stops every Worker in the account, though not
static files or the Pages site.

## 5. From a winning entry to a better router

1. **Keep the inputs.** Every ranked entry stores its season, bot hash, engine
   build hash (which names the router commit), action log and results.
2. **Triage.** An entry is looked at if it beats the season's best jam-and-move
   reference bot, or if it transmitted frames and a rerun with those frames
   removed scores at least 5 points less. The second test finds protocol attacks,
   which is what we are after: jamming is expected to hurt.
3. **Reproduce it in the Python simulator.** Jamming and movement replay from the
   action log through `Adversary` and `Simulation.jam`. An attack that transmits
   depends on what it heard, so its frames mean nothing in a different run: the
   simulator runs the bot itself, through a `wayfinder-py` binding to the same
   `wasmi` host. An attack that works only in the sandbox is an engine bug, filed
   as one.
4. **File it.** A reproduced attack becomes a scenario. Its case in the
   `red_team.py` battery is the security engineer's to add, and a router weakness
   gets its own bean.
5. **Training last**, only on reproduced attacks, at most a fixed number per
   player, with whole players and whole seasons held out for testing.

**Disclosure.** A ranked bot and its replay are private by default. The board
shows a name and a score. A jam-only entry can be published by its player at any
time. One that transmits frames stays private until triage clears it, or until a
fix has shipped. The player is told which applies when they submit, and the terms
say so.

**Personal data.** The GitHub ID, the display name and what the player submits.
Deleting an account removes the row, the bots and the logs, and leaves the board
entry nameless. A regression scenario already in the repository stays, without a
name. The terms must say this, and that entries are stored and used for testing
and training. Ben approves the wording before phase 3 opens.

## 6. Security

The new trust boundary is phase 3's: a stranger's code on our account. The
security-engineer reviews phases 2 and 3.

| A player might | What stops it |
|---|---|
| Read or change the engine, to forge a score | The bot is interpreted by `wasmi`, with its own memory and no imports. |
| Escape `wasmi` | It lands inside the engine's wasm instance, which itself imports nothing that does I/O. The worst case is a wrong score for that run. |
| Escape that too | The runner has no public address and holds only the queue, the bucket, the database and the season secret. Sign-in secrets are on the other Worker. |
| Run for ever, or exhaust memory | Fuel, memory and module limits, then the Worker's CPU limit. |
| Run up a bill | The daily caps, then the account's spending limit (§4.3). |
| Learn the hidden seeds | The bot is given its own random seed, not the match's. Only the mean score is returned. |
| Send a poisoned dataset | §5, step 5. |
| Attack the page | Names are drawn with `textContent`, under the site's content security policy. |

Node keys are derived from the match seed, so **whoever knows a seed holds every
node's key**. That is fine for practice, where only the player loses. It is why
ranked seeds stay on the server until the season ends.

Two bugs in one interpreter would be needed to do more than corrupt a score, so
the runner pins its `wasmi` version, and an advisory against it closes ranked
play until it is updated.

## 7. Observability

The runner records, per run: engine build, CPU time, fuel used, ignored actions
and how the bot ended. A `/status` page shows queue depth, entries today against
the cap, and whether ranked play is open. A message that fails three times goes
to the dead-letter queue and its entry is shown as "could not run", never as a
score. If a match needs a router signal that does not exist, it goes into
`CentralRouter` through the `add-metric` skill, not into the game.

## 8. Alternatives considered

- **Cloudflare Dynamic Workers for bots.** Built for this, and faster, since the
  bot is compiled. But the limit is CPU time, not instructions, so a slow machine
  can fail a bot that passed elsewhere, and practice in the browser would be a
  different runtime. `wasmi` gives one runtime everywhere, and at the budgets in
  §3.2 speed does not matter.
- **A container or VM with `wasmtime`.** Native code would cut the signed match
  from 13 s to about 5 s and has the same fuel idea. Cloudflare Containers charges
  $0.00002 per vCPU-second, the same as Workers' CPU rate, plus memory, and it is
  an image to patch. It is the fallback if the runner outgrows Workers' limits.
  The runner is ordinary Rust, so that is a new shell, not a rewrite.
- **The Oracle machine that runs the certificate authority.** Free, but it holds
  the mesh root of trust. Strangers' code does not go there.
- **JavaScript or Python bots.** Easier to start with, but far harder to bound
  and to make repeatable. Anything that compiles to wasm without imports works.
- **A new seed set per entry.** Harder to tune against, but scores would no
  longer compare: the seed-to-seed spread (M2) is as big as the gaps on the board.
- **Unauthenticated bots first.** Quicker and 25 times cheaper, but forged route
  announcements win and teach nothing.

Sources: [Workers limits](https://developers.cloudflare.com/workers/platform/limits/),
[Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/),
[static assets billing](https://developers.cloudflare.com/workers/static-assets/billing-and-limitations/),
[spending limits](https://developers.cloudflare.com/workers/platform/spend-management/),
[Dynamic Workers pricing](https://developers.cloudflare.com/dynamic-workers/pricing/),
[Containers pricing](https://developers.cloudflare.com/containers/pricing/),
[MCP authorization](https://developers.cloudflare.com/agents/model-context-protocol/protocol/authorization/).

## 9. Decisions

Ben's, each with the recommendation this doc is written to:

1. **Host:** Cloudflare Workers on `game.wayfndr.dev`, from phase 1 (§4.1).
2. **Spend:** nothing until phase 3, then Workers Paid with a 100-entry daily cap
   (about $14 a month at the cap) and a $25 spending limit (§4.3).
3. **Sign-in:** GitHub only (§3.3).
4. **The gate:** phases 3 and 4 do not start unless phase 1 passes its fun test
   (§3.1). Phase 2's authenticated nodes may start earlier, since the sandbox can
   use them anyway.
5. **Disclosure:** entries private by default (§5).

For the implementing session:

6. The per-map jammer power and the 5-point vetting margin, once
   `make_maps` has run on a few hundred maps.
7. The attacker's energy budget and speed, tuned so the reference bot scores
   roughly 20–40.
8. Whether to speed up signed matches first. Signature checks are the likely
   cost, but M3 did not profile it.

## 10. File map

- `libs/wayfinder-sandbox/src/engine.rs`: `Engine::new` and `fresh_driver`
  (authenticated nodes), `handle` (the attacker's events).
- `libs/wayfinder-sandbox/src/radio.rs`: `Medium`, which must accept a
  transmitter that is not a node, and one that moves.
- `libs/wayfinder-sandbox/src/scenario.rs` and `sim/src/wayfinder_sim/sandbox.py`:
  the `auth` field. A change to one is a change to both.
- `libs/wayfinder-log/src/clock.rs`: the wasm32 clock.
- `libs/wayfinder-tick-driver/src/lib.rs`: `router_mut().set_auth`,
  `set_epoch_unix`.
- `sim/src/wayfinder_sim/scenario.py`: `_build_driver`, `_install_credential`,
  `_session_entropy`, `inject`, `jam`.
- `sim/src/wayfinder_sim/adversary.py`: the attacker being ported.
- `www/sim/sandbox/`: the editor, playback, sharing and worker phase 1 reuses.
- `infra/oracle/site.tf`, `.github/workflows/site.yml`: the patterns `infra/game/`
  and `game.yml` follow. `.github/` is Ben's, so the workflow is proposed in its
  phase's PR for Ben to add.
